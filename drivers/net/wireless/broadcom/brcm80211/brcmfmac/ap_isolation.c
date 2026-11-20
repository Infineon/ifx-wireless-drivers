// SPDX-License-Identifier: ISC
/*
 * AP isolation helpers for GTK abuse and gateway bounce mitigation.
 */

#include <linux/etherdevice.h>
#include <linux/if_arp.h>
#include <linux/inetdevice.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/spinlock.h>
#include <net/addrconf.h>
#include <net/arp.h>
#include <net/ipv6.h>
#include <net/neighbour.h>
#include <net/ndisc.h>

#include "core.h"
#include "debug.h"

#define ARP_DATA_LEN				28	/* ARP data length */
#define ARP_OPC_OFFSET				6	/* ARP opcode offset */
#define ARP_SRC_ETH_OFFSET			8	/* ARP source MAC offset */
#define ARP_SRC_IP_OFFSET			14	/* ARP source IPv4 offset */

#define DHCP_PORT_SERVER			67	/* DHCP server UDP port */
#define DHCP_PORT_CLIENT			68	/* DHCP client UDP port */
#define DHCP_MAGIC_COOKIE_OFFSET		236
#define DHCP_YIADDR_OFFSET			16
#define DHCP_CHADDR_OFFSET			28
#define DHCP_OPTION_TAG_OFFSET			4
#define DHCP_OPTION_LEN_OFFSET			5
#define DHCP_OPTION_MSG_TYPE_OFFSET		6
#define DHCP_OPTION_MSG_TYPE_TAG		53
#define DHCP_MSG_TYPE_ACK			5

static const u8 brcmf_dhcp_magic_cookie[] = { 0x63, 0x82, 0x53, 0x63 };

#define BRCMF_IPMAP_HASH_SIZE			16
#define BRCMF_IPMAP_HASH_MASK			(BRCMF_IPMAP_HASH_SIZE - 1)

/* Subnet masks for classful networks */
#define IPV4_MASK_CLASS_A		0xFF000000
#define IPV4_MASK_CLASS_B		0xFFFF0000
#define IPV4_MASK_CLASS_C		0xFFFFFF00

/* Check if IP is a directed broadcast for a given subnet mask */
#define IS_DIRECTED_BROADCAST_MASK(ip, mask) (((ip) & ~(mask)) == ~(mask))

/* Check if IP is a directed broadcast for any common classful network */
#define IS_DIRECTED_BROADCAST(ip) \
	(IS_DIRECTED_BROADCAST_MASK(ip, IPV4_MASK_CLASS_A) || \
	 IS_DIRECTED_BROADCAST_MASK(ip, IPV4_MASK_CLASS_B) || \
	 IS_DIRECTED_BROADCAST_MASK(ip, IPV4_MASK_CLASS_C))

/* Check if IPv4 address is a multicast address (224.0.0.0 - 239.255.255.255) */
#define IPV4_ADDR_IS_MULTICAST(ip) (((ntohl(ip) & 0xF0000000) == 0xE0000000))

struct brcmf_ip_map_entry {
	struct brcmf_ip_map_entry *next;
	u8 ea[ETH_ALEN];
	union {
		__be32 ipv4;
		struct in6_addr ipv6;
	} ip;
	u8 ip_ver;
};

struct brcmf_ip_map_table {
	struct brcmf_ip_map_entry *hash[BRCMF_IPMAP_HASH_SIZE];
	spinlock_t lock;
};

static inline u8 brcmf_ipmap_hash_ipv4(__be32 ipv4)
{
	return (u8)(ipv4 & 0xFF) & BRCMF_IPMAP_HASH_MASK;
}

static inline u8 brcmf_ipmap_hash_ipv6(const struct in6_addr *ipv6)
{
	return ipv6->s6_addr[15] & BRCMF_IPMAP_HASH_MASK;
}

static bool brcmf_ipmap_lookup(struct brcmf_if *ifp, __be32 ipv4,
			       const struct in6_addr *ipv6, u8 ip_ver, u8 *ea)
{
	struct brcmf_ip_map_table *table;
	struct brcmf_ip_map_entry *entry;
	u8 hash_idx;
	bool found = false;

	if (!ifp || !ifp->ip_map_table || !ea)
		return false;

	table = ifp->ip_map_table;
	if (ip_ver == 4)
		hash_idx = brcmf_ipmap_hash_ipv4(ipv4);
	else if (ip_ver == 6 && ipv6)
		hash_idx = brcmf_ipmap_hash_ipv6(ipv6);
	else
		return false;

	spin_lock_bh(&table->lock);
	for (entry = table->hash[hash_idx]; entry; entry = entry->next) {
		if (entry->ip_ver != ip_ver)
			continue;
		if (ip_ver == 4 && entry->ip.ipv4 == ipv4) {
			memcpy(ea, entry->ea, ETH_ALEN);
			found = true;
			break;
		}
		if (ip_ver == 6 && ipv6 && ipv6_addr_equal(&entry->ip.ipv6, ipv6)) {
			memcpy(ea, entry->ea, ETH_ALEN);
			found = true;
			break;
		}
	}
	spin_unlock_bh(&table->lock);

	return found;
}

static void brcmf_ipmap_update(struct brcmf_if *ifp, const u8 *ea, __be32 ipv4,
			       const struct in6_addr *ipv6, u8 ip_ver)
{
	struct brcmf_ip_map_table *table;
	struct brcmf_ip_map_entry *entry, *new_entry;
	u8 hash_idx;
	bool found = false;

	if (!ifp || !ea || (ip_ver != 4 && ip_ver != 6))
		return;

	if (!ifp->ip_map_table) {
		table = kzalloc(sizeof(*table), GFP_ATOMIC);
		if (!table)
			return;
		spin_lock_init(&table->lock);
		ifp->ip_map_table = table;
	} else {
		table = ifp->ip_map_table;
	}

	if (ip_ver == 4)
		hash_idx = brcmf_ipmap_hash_ipv4(ipv4);
	else
		hash_idx = brcmf_ipmap_hash_ipv6(ipv6);

	spin_lock_bh(&table->lock);
	for (entry = table->hash[hash_idx]; entry; entry = entry->next) {
		if (entry->ip_ver != ip_ver)
			continue;
		if ((ip_ver == 4 && entry->ip.ipv4 == ipv4) ||
		    (ip_ver == 6 && ipv6 && ipv6_addr_equal(&entry->ip.ipv6, ipv6))) {
			memcpy(entry->ea, ea, ETH_ALEN);
			found = true;
			break;
		}
	}

	if (!found) {
		new_entry = kzalloc(sizeof(*new_entry), GFP_ATOMIC);
		if (new_entry) {
			memcpy(new_entry->ea, ea, ETH_ALEN);
			new_entry->ip_ver = ip_ver;
			if (ip_ver == 4) {
				new_entry->ip.ipv4 = ipv4;
				brcmf_dbg(INFO, "IPMAP: Added IPv4 %pM -> %pI4\n",
					  ea, &ipv4);
			} else {
				memcpy(&new_entry->ip.ipv6, ipv6, sizeof(struct in6_addr));
				brcmf_dbg(INFO, "IPMAP: Added IPv6 %pM -> %pI6c\n",
					  ea, ipv6);
			}
			new_entry->next = table->hash[hash_idx];
			table->hash[hash_idx] = new_entry;
		}
	}
	spin_unlock_bh(&table->lock);
}

void brcmf_ipmap_cleanup(struct brcmf_if *ifp)
{
	struct brcmf_ip_map_table *table;
	struct brcmf_ip_map_entry *entry, *next;
	int i;

	if (!ifp || !ifp->ip_map_table)
		return;

	table = ifp->ip_map_table;
	for (i = 0; i < BRCMF_IPMAP_HASH_SIZE; i++) {
		entry = table->hash[i];
		while (entry) {
			next = entry->next;
			kfree(entry);
			entry = next;
		}
	}

	kfree(table);
	ifp->ip_map_table = NULL;

	brcmf_dbg(INFO, "IP map table cleaned up\n");
}

void brcmf_ipmap_del_by_mac(struct brcmf_if *ifp, const u8 *ea)
{
	struct brcmf_ip_map_table *table;
	struct brcmf_ip_map_entry *entry, *prev, *next;
	int i;
	int removed = 0;

	if (!ifp || !ifp->ip_map_table || !ea)
		return;

	table = ifp->ip_map_table;
	spin_lock_bh(&table->lock);
	for (i = 0; i < BRCMF_IPMAP_HASH_SIZE; i++) {
		prev = NULL;
		entry = table->hash[i];
		while (entry) {
			next = entry->next;
			if (!memcmp(entry->ea, ea, ETH_ALEN)) {
				if (prev)
					prev->next = next;
				else
					table->hash[i] = next;
				kfree(entry);
				removed++;
			} else {
				prev = entry;
			}
			entry = next;
		}
	}
	spin_unlock_bh(&table->lock);

	if (removed) {
		brcmf_dbg(INFO, "Removed %d IP map entries for STA %pM\n",
			  removed, ea);
	}
}

#ifdef CONFIG_INET
static __be32 brcmf_get_ap_ipv4(struct brcmf_if *ifp)
{
	struct in_device *in_dev;
	__be32 ap_ip = 0;

	if (!ifp || !ifp->ndev)
		return 0;

	rcu_read_lock();
	in_dev = __in_dev_get_rcu(ifp->ndev);
	if (in_dev && in_dev->ifa_list)
		ap_ip = in_dev->ifa_list->ifa_address;
	rcu_read_unlock();

	brcmf_dbg(INFO, "AP IPv4 = %pI4\n", &ap_ip);
	return ap_ip;
}

static void brcmf_ipmap_learn_dhcp(struct brcmf_if *ifp, u8 *pktdata, int pktlen)
{
	struct iphdr *iph;
	struct udphdr *udph;
	u8 *dhcp;
	__be32 yiaddr;
	u8 chaddr[ETH_ALEN];

	if (pktlen < ETH_HLEN + sizeof(struct iphdr) + sizeof(struct udphdr) +
		     DHCP_CHADDR_OFFSET + ETH_ALEN)
		return;

	iph = (struct iphdr *)(pktdata + ETH_HLEN);
	if (iph->version != 4 || iph->protocol != IPPROTO_UDP)
		return;

	udph = (struct udphdr *)((u8 *)iph + iph->ihl * 4);
	if (ntohs(udph->source) != DHCP_PORT_SERVER ||
	    ntohs(udph->dest) != DHCP_PORT_CLIENT)
		return;

	dhcp = (u8 *)udph + sizeof(*udph);
	if (memcmp(&dhcp[DHCP_MAGIC_COOKIE_OFFSET], brcmf_dhcp_magic_cookie,
		   sizeof(brcmf_dhcp_magic_cookie)) != 0)
		return;

	if (dhcp[DHCP_MAGIC_COOKIE_OFFSET + DHCP_OPTION_TAG_OFFSET] !=
	    DHCP_OPTION_MSG_TYPE_TAG ||
	    dhcp[DHCP_MAGIC_COOKIE_OFFSET + DHCP_OPTION_LEN_OFFSET] != 1 ||
	    dhcp[DHCP_MAGIC_COOKIE_OFFSET + DHCP_OPTION_MSG_TYPE_OFFSET] !=
	    DHCP_MSG_TYPE_ACK)
		return;

	memcpy(&yiaddr, &dhcp[DHCP_YIADDR_OFFSET], sizeof(yiaddr));
	memcpy(chaddr, &dhcp[DHCP_CHADDR_OFFSET], ETH_ALEN);

	if (yiaddr && !is_zero_ether_addr(chaddr) && !is_broadcast_ether_addr(chaddr)) {
		brcmf_dbg(INFO, "DHCP ACK: Learning IP %pI4 -> MAC %pM\n", &yiaddr, chaddr);
		brcmf_ipmap_update(ifp, chaddr, yiaddr, NULL, 4);
	}
}

static void brcmf_ipmap_learn_arp(struct brcmf_if *ifp, u8 *pktdata, int pktlen)
{
	u8 *arp;
	__be32 src_ip;
	u8 src_ea[ETH_ALEN];
	u16 oper;

	if (pktlen < ETH_HLEN + ARP_DATA_LEN)
		return;

	arp = pktdata + ETH_HLEN;
	memcpy(&oper, arp + ARP_OPC_OFFSET, sizeof(oper));
	oper = ntohs(oper);
	if (oper != ARPOP_REPLY && oper != ARPOP_REQUEST)
		return;

	memcpy(src_ea, arp + ARP_SRC_ETH_OFFSET, ETH_ALEN);
	if (is_zero_ether_addr(src_ea) || is_broadcast_ether_addr(src_ea) ||
	    is_multicast_ether_addr(src_ea))
		return;

	memcpy(&src_ip, arp + ARP_SRC_IP_OFFSET, sizeof(src_ip));
	if (!src_ip || src_ip == htonl(INADDR_BROADCAST))
		return;

	brcmf_dbg(INFO, "ARP: Learning IP %pI4 -> MAC %pM\n", &src_ip, src_ea);
	brcmf_ipmap_update(ifp, src_ea, src_ip, NULL, 4);
}

static bool brcmf_is_sta_ipv4(struct brcmf_pub *drvr, __be32 ip_addr)
{
	struct neighbour *neigh = NULL;
	struct net_device *master_dev;
	struct brcmf_if *ifp_check;
	u8 learned_mac[ETH_ALEN];
	int i;

	if (!drvr)
		return false;

	for (i = 0; i < BRCMF_MAX_IFS; i++) {
		ifp_check = drvr->iflist[i];
		if (!ifp_check || !ifp_check->ndev)
			continue;

		if (brcmf_ipmap_lookup(ifp_check, ip_addr, NULL, 4, learned_mac) &&
		    brcmf_find_sta(ifp_check, learned_mac)) {
			brcmf_dbg(INFO, "Found STA via IP map on ifidx %d: IP %pI4 MAC %pM\n",
				  i, &ip_addr, learned_mac);
			return true;
		}

		rcu_read_lock();
		neigh = neigh_lookup(&arp_tbl, &ip_addr, ifp_check->ndev);
		if (!neigh) {
			master_dev = netdev_master_upper_dev_get_rcu(ifp_check->ndev);
			if (master_dev)
				neigh = neigh_lookup(&arp_tbl, &ip_addr, master_dev);
		}

		if (neigh) {
			if ((neigh->nud_state & NUD_VALID) && !is_zero_ether_addr(neigh->ha) &&
			    brcmf_find_sta(ifp_check, neigh->ha)) {
				brcmf_dbg(INFO, "Found STA via neigh cache on ifidx %d: IP %pI4 MAC %pM\n",
					  i, &ip_addr, neigh->ha);
				neigh_release(neigh);
				rcu_read_unlock();
				return true;
			}
			neigh_release(neigh);
		}
		rcu_read_unlock();
	}

	return false;
}

static bool brcmf_check_gateway_bounce_ipv4(struct brcmf_pub *drvr, struct brcmf_if *ifp,
					    struct ethhdr *eh, u8 *pktdata, int pktlen)
{
	struct iphdr *iph;
	__be32 ap_ip;
	__be32 dst_ip;

	if (!ifp || !ifp->ndev || pktlen < ETH_HLEN + sizeof(struct iphdr))
		return false;

	iph = (struct iphdr *)(pktdata + ETH_HLEN);
	if (iph->version != 4)
		return false;

	dst_ip = iph->daddr;
	brcmf_dbg(INFO, "Checking dst IP %pI4\n", &dst_ip);

	ap_ip = brcmf_get_ap_ipv4(ifp);
	if (ap_ip != 0 && dst_ip == ap_ip) {
		brcmf_dbg(INFO, "Destination is AP IPv4, allow\n");
		return false;
	}

	if (brcmf_is_sta_ipv4(drvr, dst_ip)) {
		brcmf_err("CVE-2026-23811: IPv4 gateway bounce detected! STA %pM -> STA IP %pI4, dropping\n",
			  eh->h_source, &dst_ip);
		return true;
	}

	return false;
}

static bool brcmf_check_gtk_abuse_attack(struct ethhdr *eh, u8 *pktdata, int pktlen)
{
	struct iphdr *iph;
	__be32 dest_ip;

	if (!is_broadcast_ether_addr(eh->h_dest))
		return false;

	switch (ntohs(eh->h_proto)) {
	case ETH_P_IP:
		if (pktlen < ETH_HLEN + sizeof(struct iphdr))
			return false;
		iph = (struct iphdr *)(pktdata + ETH_HLEN);
		if (iph->version != 4)
			return false;
		dest_ip = iph->daddr;
		if (IPV4_ADDR_IS_MULTICAST(dest_ip))
			return false;
		if (dest_ip != htonl(INADDR_BROADCAST) && !IS_DIRECTED_BROADCAST(dest_ip)) {
			brcmf_err("GTK Abuse: Drop broadcast frame with unicast IPv4 dest: %pI4\n",
				  &dest_ip);
			return true;
		}
		break;
	case ETH_P_IPV6:
#if IS_ENABLED(CONFIG_IPV6)
		if (pktlen < ETH_HLEN + sizeof(struct ipv6hdr))
			return false;
		iph = (struct iphdr *)(pktdata + ETH_HLEN);
		{
			struct ipv6hdr *ip6h = (struct ipv6hdr *)iph;

			if (ip6h->version != 6)
				return false;
			if (ipv6_addr_is_multicast(&ip6h->daddr))
				return false;
			brcmf_err("GTK Abuse: Drop broadcast frame with unicast IPv6 dest: %pI6c\n",
				  &ip6h->daddr);
			return true;
		}
#endif
		break;
	default:
		break;
	}

	return false;
}
#endif /* CONFIG_INET */

#if IS_ENABLED(CONFIG_IPV6)
static bool brcmf_get_ap_ipv6(struct brcmf_if *ifp, struct in6_addr *ap_ip6)
{
	struct inet6_dev *in6_dev;
	struct inet6_ifaddr *ifa6;
	bool found = false;

	if (!ifp || !ifp->ndev || !ap_ip6)
		return false;

	rcu_read_lock();
	in6_dev = __in6_dev_get(ifp->ndev);
	if (in6_dev) {
		list_for_each_entry_rcu(ifa6, &in6_dev->addr_list, if_list) {
			if (!(ifa6->flags & IFA_F_TENTATIVE)) {
				memcpy(ap_ip6, &ifa6->addr, sizeof(*ap_ip6));
				found = true;
				if (!(ipv6_addr_type(&ifa6->addr) & IPV6_ADDR_LINKLOCAL))
					break;
			}
		}
	}
	rcu_read_unlock();

	if (found)
		brcmf_dbg(INFO, "AP IPv6 = %pI6c\n", ap_ip6);

	return found;
}

static void brcmf_ipmap_learn_ndp(struct brcmf_if *ifp, u8 *pktdata, int pktlen)
{
	struct ipv6hdr *ip6h;
	struct icmp6hdr *icmp6h;
	struct nd_msg *nd_msg;
	struct nd_opt_hdr *opt;
	u8 *target_ea = NULL;
	int opt_len;

	if (pktlen < ETH_HLEN + sizeof(struct ipv6hdr) + sizeof(struct icmp6hdr) +
		     sizeof(struct nd_msg))
		return;

	ip6h = (struct ipv6hdr *)(pktdata + ETH_HLEN);
	if (ip6h->version != 6 || ip6h->nexthdr != IPPROTO_ICMPV6)
		return;

	icmp6h = (struct icmp6hdr *)((u8 *)ip6h + sizeof(struct ipv6hdr));
	if (icmp6h->icmp6_type != NDISC_NEIGHBOUR_ADVERTISEMENT)
		return;

	nd_msg = (struct nd_msg *)icmp6h;
	opt = (struct nd_opt_hdr *)((u8 *)nd_msg + sizeof(struct nd_msg));
	opt_len = pktlen - ETH_HLEN - sizeof(struct ipv6hdr) - sizeof(struct nd_msg);

	while (opt_len > 0 && opt->nd_opt_len > 0) {
		if (opt->nd_opt_type == ND_OPT_TARGET_LL_ADDR && opt->nd_opt_len == 1) {
			target_ea = (u8 *)opt + 2;
			break;
		}
		opt_len -= opt->nd_opt_len * 8;
		opt = (struct nd_opt_hdr *)((u8 *)opt + opt->nd_opt_len * 8);
	}

	if (target_ea && !is_zero_ether_addr(target_ea) && !is_broadcast_ether_addr(target_ea)) {
		brcmf_dbg(INFO, "NDP NA: Learning IPv6 %pI6c -> MAC %pM\n",
			  &nd_msg->target, target_ea);
		brcmf_ipmap_update(ifp, target_ea, 0, &nd_msg->target, 6);
	}
}

static bool brcmf_is_sta_ipv6(struct brcmf_pub *drvr, struct in6_addr *ip6_addr)
{
	struct neighbour *neigh = NULL;
	struct net_device *master_dev;
	struct brcmf_if *ifp_check;
	u8 learned_mac[ETH_ALEN];
	int i;

	if (!drvr || !ip6_addr)
		return false;

	for (i = 0; i < BRCMF_MAX_IFS; i++) {
		ifp_check = drvr->iflist[i];
		if (!ifp_check || !ifp_check->ndev)
			continue;

		if (brcmf_ipmap_lookup(ifp_check, 0, ip6_addr, 6, learned_mac) &&
		    brcmf_find_sta(ifp_check, learned_mac)) {
			brcmf_dbg(INFO, "Found STA via IP map on ifidx %d: IPv6 %pI6c MAC %pM\n",
				  i, ip6_addr, learned_mac);
			return true;
		}

		rcu_read_lock();
		neigh = neigh_lookup(&nd_tbl, ip6_addr, ifp_check->ndev);
		if (!neigh) {
			master_dev = netdev_master_upper_dev_get_rcu(ifp_check->ndev);
			if (master_dev)
				neigh = neigh_lookup(&nd_tbl, ip6_addr, master_dev);
		}

		if (neigh) {
			if ((neigh->nud_state & NUD_VALID) && !is_zero_ether_addr(neigh->ha) &&
			    brcmf_find_sta(ifp_check, neigh->ha)) {
				brcmf_dbg(INFO, "Found STA via neigh cache on ifidx %d: IPv6 %pI6c MAC %pM\n",
					  i, ip6_addr, neigh->ha);
				neigh_release(neigh);
				rcu_read_unlock();
				return true;
			}
			neigh_release(neigh);
		}
		rcu_read_unlock();
	}

	return false;
}

static bool brcmf_check_gateway_bounce_ipv6(struct brcmf_pub *drvr, struct brcmf_if *ifp,
					    struct ethhdr *eh, u8 *pktdata, int pktlen)
{
	struct ipv6hdr *ip6h;
	struct in6_addr ap_ip6;
	struct in6_addr *dst_ip6;

	if (!ifp || !ifp->ndev || pktlen < ETH_HLEN + sizeof(struct ipv6hdr))
		return false;

	ip6h = (struct ipv6hdr *)(pktdata + ETH_HLEN);
	if (ip6h->version != 6)
		return false;

	dst_ip6 = &ip6h->daddr;
	if (ipv6_addr_is_multicast(dst_ip6) || (ipv6_addr_type(dst_ip6) & IPV6_ADDR_LINKLOCAL))
		return false;

	brcmf_dbg(INFO, "Checking dst IPv6 %pI6c\n", dst_ip6);

	if (brcmf_get_ap_ipv6(ifp, &ap_ip6)) {
		if (ipv6_addr_equal(dst_ip6, &ap_ip6)) {
			brcmf_dbg(INFO, "Destination is AP IPv6, allow\n");
			return false;
		}
	}

	if (brcmf_is_sta_ipv6(drvr, dst_ip6)) {
		brcmf_err("CVE-2026-23811: IPv6 gateway bounce detected! STA %pM -> STA IPv6 %pI6c, dropping\n",
			  eh->h_source, dst_ip6);
		return true;
	}

	return false;
}

static bool brcmf_check_gateway_bounce_attack(struct brcmf_pub *drvr, struct brcmf_if *ifp,
					      struct ethhdr *eh, u8 *pktdata, int pktlen)
{
	if (!drvr || !ifp || !eh || !pktdata || pktlen < ETH_HLEN)
		return false;

	/* Gateway bounce only matters when clients are isolated from each other */
	if (!ifp->ap_isolate)
		return false;

	if (!brcmf_find_sta(ifp, eh->h_source))
		return false;

	/* L2 DA already points to another STA: plain intra-BSS forwarding, not a bounce */
	if (brcmf_find_sta(ifp, eh->h_dest))
		return false;

	switch (ntohs(eh->h_proto)) {
	case ETH_P_IP:
		return brcmf_check_gateway_bounce_ipv4(drvr, ifp, eh, pktdata, pktlen);
	case ETH_P_IPV6:
		return brcmf_check_gateway_bounce_ipv6(drvr, ifp, eh, pktdata, pktlen);
	default:
		return false;
	}
}
#endif /* CONFIG_IPV6 */

bool brcmf_ap_isolation_rx(struct brcmf_pub *drvr, struct brcmf_if *ifp,
			   struct ethhdr *eh, u8 *pktdata, int pktlen)
{
	if (!drvr || !ifp || !eh || !pktdata || pktlen < ETH_HLEN)
		return false;

#ifdef CONFIG_INET
	/* GTK abuse attack check applies to both STA and AP modes */
	if (brcmf_check_gtk_abuse_attack(eh, pktdata, pktlen))
		return true;
#endif /* CONFIG_INET */

	/* Remaining checks are AP-only */
	if (!ifp->isap)
		return false;

#ifdef CONFIG_INET
	switch (ntohs(eh->h_proto)) {
	case ETH_P_IP:
		brcmf_ipmap_learn_dhcp(ifp, pktdata, pktlen);
		break;
	case ETH_P_ARP:
		brcmf_ipmap_learn_arp(ifp, pktdata, pktlen);
		break;
	default:
		break;
	}
#endif /* CONFIG_INET */

#if IS_ENABLED(CONFIG_IPV6)
	if (ntohs(eh->h_proto) == ETH_P_IPV6)
		brcmf_ipmap_learn_ndp(ifp, pktdata, pktlen);
#endif /* CONFIG_IPV6 */

#ifdef CONFIG_INET
	if (brcmf_check_gateway_bounce_attack(drvr, ifp, eh, pktdata, pktlen))
		return true;
#endif /* CONFIG_INET */

	return false;
}
