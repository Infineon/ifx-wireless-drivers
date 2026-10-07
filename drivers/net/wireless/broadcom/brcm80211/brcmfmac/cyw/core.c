// SPDX-License-Identifier: ISC
/*
 * Copyright (c) 2022 Broadcom Corporation
 */
#include <linux/errno.h>
#include <linux/types.h>
#include <linux/string.h>
#include <linux/unaligned.h>
#include <core.h>
#include <bus.h>
#include <fwvid.h>
#include <fwil.h>
#include <fweh.h>
#include <common.h>
#include <feature.h>
#include <twt.h>

#include "vops.h"
#include "fwil_types.h"

/* event definitions */
#define BRCMF_CYW_E_EXT_AUTH_REQ	187
#define BRCMF_CYW_E_EXT_AUTH_FRAME_RX	188
#define BRCMF_CYW_E_MGMT_FRAME_TXS	189
#define BRCMF_CYW_E_MGMT_FRAME_TXS_OC	190
#define BRCMF_CYW_E_RSSI		56
#define BRCMF_CYW_E_LAST		197

#define BRCMF_WLAN_AUTH_PASN		7
#define BRCMF_WLAN_AUTH_PASN_AUTH2	2
#define BRCMF_AUTH_FRAME_LEN		offsetof(struct ieee80211_mgmt, \
					 u.auth.variable)
#define BRCMF_AUTH_BODY_LEN		(BRCMF_AUTH_FRAME_LEN - \
					 offsetof(struct ieee80211_mgmt, u))

static int brcmf_cyw_set_sae_pwd(struct brcmf_if *ifp,
				 struct cfg80211_crypto_settings *crypto)
{
	struct brcmf_pub *drvr = ifp->drvr;
	struct brcmf_wsec_sae_pwd_le sae_pwd;
	u16 pwd_len = crypto->sae_pwd_len;
	int err;

	if (pwd_len > BRCMF_WSEC_MAX_SAE_PASSWORD_LEN) {
		bphy_err(drvr, "sae_password must be less than %d\n",
			 BRCMF_WSEC_MAX_SAE_PASSWORD_LEN);
		return -EINVAL;
	}

	sae_pwd.key_len = cpu_to_le16(pwd_len);
	memcpy(sae_pwd.key, crypto->sae_pwd, pwd_len);

	err = brcmf_fil_iovar_data_set(ifp, "sae_password", &sae_pwd,
				       sizeof(sae_pwd), NULL);
	if (err < 0)
		bphy_err(drvr, "failed to set SAE password in firmware (len=%u)\n",
			 pwd_len);

	return err;
}

static const struct brcmf_fweh_event_map brcmf_cyw_event_map = {
	.items = {
		{ BRCMF_E_EXT_AUTH_REQ, BRCMF_CYW_E_EXT_AUTH_REQ },
		{ BRCMF_E_EXT_AUTH_FRAME_RX, BRCMF_CYW_E_EXT_AUTH_FRAME_RX },
		{ BRCMF_E_MGMT_FRAME_TXSTATUS, BRCMF_CYW_E_MGMT_FRAME_TXS },
		{
			BRCMF_E_MGMT_FRAME_OFFCHAN_DONE,
			BRCMF_CYW_E_MGMT_FRAME_TXS_OC
		},
		{ BRCMF_E_RSSI, BRCMF_CYW_E_RSSI },
	},
	.n_items = 5
};

static int brcmf_cyw_alloc_fweh_info(struct brcmf_pub *drvr)
{
	struct brcmf_fweh_info *fweh;

	fweh = kzalloc(struct_size(fweh, evt_handler, BRCMF_CYW_E_LAST),
		       GFP_KERNEL);
	if (!fweh)
		return -ENOMEM;

	fweh->num_event_codes = BRCMF_CYW_E_LAST;
	fweh->event_map = &brcmf_cyw_event_map;
	drvr->fweh = fweh;
	return 0;
}

static int brcmf_cyw_activate_events(struct brcmf_if *ifp)
{
	struct brcmf_fweh_info *fweh = ifp->drvr->fweh;
	struct brcmf_eventmsgs_ext *eventmask_msg;
	u32 msglen;
	int err;

	msglen = sizeof(*eventmask_msg) + fweh->event_mask_len;
	eventmask_msg = kzalloc(msglen, GFP_KERNEL);
	if (!eventmask_msg)
		return -ENOMEM;
	eventmask_msg->ver = EVENTMSGS_VER;
	eventmask_msg->command = CYW_EVENTMSGS_SET_MASK;
	eventmask_msg->len = fweh->event_mask_len;
	memcpy(eventmask_msg->mask, fweh->event_mask, fweh->event_mask_len);

	err = brcmf_fil_iovar_data_set(ifp, "event_msgs_ext", eventmask_msg,
				       msglen, NULL);
	kfree(eventmask_msg);
	return err;
}

static
int brcmf_cyw_mgmt_tx(struct wiphy *wiphy, struct wireless_dev *wdev,
		      struct cfg80211_mgmt_tx_params *params, u64 *cookie)
{
	struct brcmf_cfg80211_info *cfg = wiphy_to_cfg(wiphy);
	struct ieee80211_channel *chan = params->chan;
	struct brcmf_pub *drvr = cfg->pub;
	const u8 *buf = params->buf;
	size_t len = params->len;
	const struct ieee80211_mgmt *mgmt;
	struct brcmf_cfg80211_vif *vif;
	s32 err = 0;
	bool ack = false;
	__le16 hw_ch;
	struct brcmf_mf_params_le *mf_params;
	u32 mf_params_len;
	s32 ready;
	u16 auth_alg;
	u16 auth_transaction;

	brcmf_dbg(TRACE, "Enter\n");

	mgmt = (const struct ieee80211_mgmt *)buf;

	if (!ieee80211_is_auth(mgmt->frame_control))
		return brcmf_cfg80211_mgmt_tx(wiphy, wdev, params, cookie);

	if (len < offsetof(struct ieee80211_mgmt, u.auth.variable)) {
		bphy_err(drvr, "Auth frame too short: len=%zu\n", len);
		return -EINVAL;
	}

	auth_alg = le16_to_cpu(mgmt->u.auth.auth_alg);
	auth_transaction = le16_to_cpu(mgmt->u.auth.auth_transaction);

	*cookie = 0;
	vif = container_of(wdev, struct brcmf_cfg80211_vif, wdev);

	reinit_completion(&vif->mgmt_tx);
	clear_bit(BRCMF_MGMT_TX_ACK, &vif->mgmt_tx_status);
	clear_bit(BRCMF_MGMT_TX_NOACK, &vif->mgmt_tx_status);
	clear_bit(BRCMF_MGMT_TX_OFF_CHAN_COMPLETED,
		  &vif->mgmt_tx_status);
	mf_params_len = offsetof(struct brcmf_mf_params_le, data) +
			(len - DOT11_MGMT_HDR_LEN);
	mf_params = kzalloc(mf_params_len, GFP_KERNEL);
	if (!mf_params)
		return -ENOMEM;

	mf_params->dwell_time = cpu_to_le32(MGMT_AUTH_FRAME_DWELL_TIME);
	mf_params->len = cpu_to_le16(len - DOT11_MGMT_HDR_LEN);
	mf_params->frame_control = mgmt->frame_control;

	if (chan) {
		hw_ch = cpu_to_le16(chan->hw_value);
	} else {
		err = brcmf_fil_cmd_data_get(vif->ifp, BRCMF_C_GET_CHANNEL,
					     &hw_ch, sizeof(hw_ch));
		if (err) {
			bphy_err(drvr, "unable to get current hw channel\n");
			goto free;
		}
	}
	mf_params->channel = hw_ch;

	memcpy(&mf_params->da[0], &mgmt->da[0], ETH_ALEN);
	memcpy(&mf_params->bssid[0], &mgmt->bssid[0], ETH_ALEN);
	*cookie = (u64)(uintptr_t)mf_params->data;
	mf_params->packet_id = cpu_to_le32(*cookie);
	memcpy(mf_params->data, &buf[DOT11_MGMT_HDR_LEN],
	       le16_to_cpu(mf_params->len));

	brcmf_dbg(TRACE, "Auth frame, cookie=%d, fc=%04x, len=%d, channel=%d\n",
		  le32_to_cpu(mf_params->packet_id),
		  le16_to_cpu(mf_params->frame_control),
		  le16_to_cpu(mf_params->len),
		  le16_to_cpu(mf_params->channel));
	if (auth_alg == BRCMF_WLAN_AUTH_PASN)
		brcmf_dbg(TRACE,
			  "P2PR2-PASN TX: auth_seq=%u iftype=%d da=%pM bssid=%pM len=%zu channel=%d\n",
			  auth_transaction, wdev->iftype, mgmt->da,
			  mgmt->bssid, len,
			  le16_to_cpu(mf_params->channel));

	vif->mgmt_tx_id = le32_to_cpu(mf_params->packet_id);
	set_bit(BRCMF_MGMT_TX_SEND_FRAME, &vif->mgmt_tx_status);

	err = brcmf_fil_bsscfg_data_set(vif->ifp, "mgmt_frame",
					mf_params, mf_params_len);
	if (err) {
		bphy_err(drvr, "Failed to send Auth frame: err=%d\n",
			 err);
		goto tx_status;
	}

	ready = wait_for_completion_timeout(&vif->mgmt_tx,
					    MGMT_AUTH_FRAME_WAIT_TIME);
	if (test_bit(BRCMF_MGMT_TX_ACK, &vif->mgmt_tx_status)) {
		brcmf_dbg(TRACE, "TX Auth frame operation is success\n");
		ack = true;
	} else {
		bphy_err(drvr, "TX Auth frame operation is %s: status=%ld)\n",
			 ready ? "failed" : "timedout", vif->mgmt_tx_status);
	}

	if (auth_alg == BRCMF_WLAN_AUTH_PASN)
		brcmf_dbg(TRACE,
			  "P2PR2-PASN TX status: cookie=%llu ack=%d status=%ld\n",
			  *cookie, ack, vif->mgmt_tx_status);

tx_status:
	cfg80211_mgmt_tx_status(wdev, *cookie, buf, len, ack,
				GFP_KERNEL);
free:
	kfree(mf_params);
	return err;
}

static int
brcmf_cyw_external_auth(struct wiphy *wiphy, struct net_device *dev,
			struct cfg80211_external_auth_params *params)
{
	struct brcmf_if *ifp;
	struct brcmf_pub *drvr;
	struct brcmf_auth_req_status_le auth_status;
	int ret = 0;
	struct brcmf_cfg80211_info *cfg = wiphy_to_cfg(wiphy);

	brcmf_dbg(TRACE, "Enter\n");

	ifp = netdev_priv(dev);
	drvr = ifp->drvr;
	if (params->status == WLAN_STATUS_SUCCESS) {
		auth_status.flags = cpu_to_le16(BRCMF_EXTAUTH_SUCCESS);
	} else {
		bphy_err(drvr, "External authentication failed: status=%d\n",
			 params->status);
		auth_status.flags = cpu_to_le16(BRCMF_EXTAUTH_FAIL);
	}

	memcpy(auth_status.peer_mac, params->bssid, ETH_ALEN);
	params->ssid.ssid_len = min_t(u8, params->ssid.ssid_len,
				      IEEE80211_MAX_SSID_LEN);
	auth_status.ssid_len = cpu_to_le32(params->ssid.ssid_len);
	memcpy(auth_status.ssid, params->ssid.ssid, params->ssid.ssid_len);

	memset(auth_status.pmkid, 0, WLAN_PMKID_LEN);
	if (params->pmkid)
		memcpy(auth_status.pmkid, params->pmkid, WLAN_PMKID_LEN);

	ret = brcmf_fil_iovar_data_set(ifp, "auth_status", &auth_status,
				       sizeof(auth_status), NULL);
	if (ret < 0)
		bphy_err(drvr, "auth_status iovar failed: ret=%d\n", ret);

	if (params->pmkid) {
		ret = brcmf_cfg80211_update_pmksa(cfg,
					 ifp,
					 params->bssid,
					 params->pmkid,
					 PMKSA_SET);
		if (ret < 0) {
			bphy_err(drvr,
				 "PMKSA_SET brcmf_update_pmksa failed: ret=%d\n",
				 ret);
		}
	}
	return ret;
}

static void brcmf_cyw_get_cfg80211_ops(struct brcmf_pub *drvr)
{
	drvr->ops->mgmt_tx = brcmf_cyw_mgmt_tx;
	drvr->ops->external_auth = brcmf_cyw_external_auth;
}

static s32
brcmf_cyw_notify_ext_auth_req(struct brcmf_if *ifp,
			      const struct brcmf_event_msg *e, void *data)
{
	struct brcmf_pub *drvr = ifp->drvr;
	struct cfg80211_external_auth_params params;
	struct brcmf_auth_req_status_le *auth_req =
		(struct brcmf_auth_req_status_le *)data;
	s32 err = 0;
	struct brcmf_auth_req_status_info_le_v2 *auth_req_v2 = NULL;
	struct brcmf_bss_info_le *bi = NULL;
	struct brcmf_cfg80211_info *cfg = drvr->config;


	brcmf_dbg(INFO, "Enter: event %s (%d) received\n",
		  brcmf_fweh_event_name(e->event_code), e->event_code);

	/* v1 is shorter than v2 header, and v1 flags may equal 2 (ABORT),
	 * so check both length and version to detect v2.
	 */
	if (e->datalen >= sizeof(*auth_req_v2) &&
	    le16_to_cpu(((struct brcmf_auth_req_status_info_le_v2 *)data)->version) ==
	    BRCMF_AUTH_REQ_STATUS_VER_2) {
		auth_req_v2 = (struct brcmf_auth_req_status_info_le_v2 *)data;
		/* Inform bss info to cfg80211 layer as during roaming
		 * Supplicant might not have scan results,if scan results
		 * are not found the SAE auth uses HNP by default and
		 * Target AP will reject the connection.
		 */
		if (e->datalen > sizeof(*auth_req_v2)) {
			bi = (struct brcmf_bss_info_le *)&auth_req_v2->bss_info_le;
			if (e->datalen - sizeof(*auth_req_v2) < sizeof(*bi) ||
			    e->datalen - sizeof(*auth_req_v2) < le32_to_cpu(bi->length)) {
				bphy_err(drvr, "Ext auth req bss info truncated. Ignoring event\n");
				return -EINVAL;
			}
			if (bi) {
				err = brcmf_cfg80211_inform_single_bss(cfg, bi);
				if (err) {
					bphy_err(drvr, "failed to update bss info, err=%d\n", err);
					return err;
				}
			} else {
				bphy_err(drvr, "External Auth request bss info is null\n");
				return -EINVAL;
			}
		}
		/* 10 ms delay to update results in cfg80211 */
		brcmf_cfg80211_delay(10);
		memset(&params, 0, sizeof(params));
		params.action = NL80211_EXTERNAL_AUTH_START;
		params.key_mgmt_suite = ntohl(WLAN_AKM_SUITE_SAE);
		params.status = WLAN_STATUS_SUCCESS;
		params.ssid.ssid_len = min_t(u32, IEEE80211_MAX_SSID_LEN,
					     le32_to_cpu(auth_req_v2->ssid_len));
		memcpy(params.ssid.ssid, auth_req_v2->ssid, params.ssid.ssid_len);
		memcpy(params.bssid, auth_req_v2->peer_mac, ETH_ALEN);
	} else {
		if (e->datalen < sizeof(*auth_req)) {
			bphy_err(drvr, "Event %s (%d) data too small. Ignore\n",
				 brcmf_fweh_event_name(e->event_code), e->event_code);
			return -EINVAL;
		}

		memset(&params, 0, sizeof(params));
		params.action = NL80211_EXTERNAL_AUTH_START;
		params.key_mgmt_suite = ntohl(WLAN_AKM_SUITE_SAE);
		params.status = WLAN_STATUS_SUCCESS;
		params.ssid.ssid_len = min_t(u32, 32, le32_to_cpu(auth_req->ssid_len));
		memcpy(params.ssid.ssid, auth_req->ssid, params.ssid.ssid_len);
		memcpy(params.bssid, auth_req->peer_mac, ETH_ALEN);
	}


	err = cfg80211_external_auth_request(ifp->ndev, &params, GFP_KERNEL);
	if (err)
		bphy_err(drvr, "Ext Auth request to supplicant failed (%d)\n",
			 err);

	return err;
}

static s32
brcmf_notify_auth_frame_rx(struct brcmf_if *ifp,
			   const struct brcmf_event_msg *e, void *data)
{
	struct brcmf_pub *drvr = ifp->drvr;
	struct brcmf_cfg80211_info *cfg = drvr->config;
	struct wireless_dev *wdev;
	u32 payload_len, mgmt_frame_len;
	struct brcmf_rx_mgmt_data *rxframe = (struct brcmf_rx_mgmt_data *)data;
	u8 *frame = (u8 *)(rxframe + 1);
	struct brcmu_chan ch;
	struct ieee80211_mgmt *mgmt_frame;
	const struct ieee80211_mgmt *rx_mgmt_frame;
	bool has_full_auth_frame;
	u16 auth_alg, auth_transaction;
	s32 freq;
	s32 err;

	brcmf_dbg(INFO, "Enter: event %s (%d) received\n",
		  brcmf_fweh_event_name(e->event_code), e->event_code);

	if (e->datalen < sizeof(*rxframe)) {
		bphy_err(drvr, "Event %s (%d) data too small. Ignore\n",
			 brcmf_fweh_event_name(e->event_code), e->event_code);
		return -EINVAL;
	}
	payload_len = e->datalen - sizeof(*rxframe);
	if (payload_len < BRCMF_AUTH_BODY_LEN) {
		bphy_err(drvr, "Event %s (%d) Auth frame too small. Ignore\n",
			 brcmf_fweh_event_name(e->event_code), e->event_code);
		return -EINVAL;
	}

	wdev = &ifp->vif->wdev;
	WARN_ON(!wdev);

	ch.chspec = be16_to_cpu(rxframe->chanspec);
	cfg->d11inf.decchspec(&ch);
	freq = ieee80211_channel_to_frequency(ch.control_ch_num,
					      BRCMU_CHAN_BAND_TO_NL80211(ch.band));

	rx_mgmt_frame = (const struct ieee80211_mgmt *)frame;
	has_full_auth_frame = payload_len >= BRCMF_AUTH_FRAME_LEN &&
		ieee80211_is_auth(rx_mgmt_frame->frame_control);
	if (has_full_auth_frame) {
		auth_alg = le16_to_cpu(rx_mgmt_frame->u.auth.auth_alg);
		auth_transaction =
			le16_to_cpu(rx_mgmt_frame->u.auth.auth_transaction);
	} else {
		auth_alg = get_unaligned_le16(frame);
		auth_transaction = get_unaligned_le16(frame + sizeof(__le16));
	}

	if (auth_alg == BRCMF_WLAN_AUTH_PASN) {
		if (has_full_auth_frame) {
			mgmt_frame_len = payload_len;
			mgmt_frame = kmemdup(frame, mgmt_frame_len, GFP_KERNEL);
		} else {
			mgmt_frame_len = payload_len +
				offsetof(struct ieee80211_mgmt, u);
			mgmt_frame = kzalloc(mgmt_frame_len, GFP_KERNEL);
			if (mgmt_frame) {
				mgmt_frame->frame_control =
					cpu_to_le16(IEEE80211_STYPE_AUTH);
				memcpy(mgmt_frame->da, wdev->address, ETH_ALEN);
				memcpy(mgmt_frame->sa, e->addr, ETH_ALEN);
				if (auth_transaction == BRCMF_WLAN_AUTH_PASN_AUTH2)
					memcpy(mgmt_frame->bssid, e->addr,
					       ETH_ALEN);
				else
					memcpy(mgmt_frame->bssid, wdev->address,
					       ETH_ALEN);
				unsafe_memcpy(&mgmt_frame->u, frame,
					      payload_len,
					      /* alloc enough buf*/);
			}
		}
		if (!mgmt_frame)
			return -ENOMEM;

		brcmf_dbg(TRACE,
			  "P2PR2-PASN RX: auth_seq=%u freq=%d da=%pM sa=%pM bssid=%pM len=%u%s\n",
			  auth_transaction, freq, mgmt_frame->da,
			  mgmt_frame->sa, mgmt_frame->bssid, mgmt_frame_len,
			  has_full_auth_frame ? "" : " reconstructed");

		cfg80211_rx_mgmt(wdev, freq, 0, (u8 *)mgmt_frame,
				 mgmt_frame_len, 0);
		kfree(mgmt_frame);
		return 0;
	}

	if (!has_full_auth_frame) {
		bphy_err(drvr, "Event %s (%d) Auth frame header missing. Ignore\n",
			 brcmf_fweh_event_name(e->event_code), e->event_code);
		return -EINVAL;
	}

	mgmt_frame_len = payload_len;
	mgmt_frame = kmemdup(frame, mgmt_frame_len, GFP_KERNEL);
	if (!mgmt_frame)
		return -ENOMEM;

	err = brcmf_fil_cmd_data_get(ifp, BRCMF_C_GET_BSSID,
				     mgmt_frame->bssid, ETH_ALEN);
	if (err)
		bphy_err(drvr, "failed to get bssid: %d\n", err);

	cfg80211_rx_mgmt(wdev, freq, 0, (u8 *)mgmt_frame, mgmt_frame_len,
			 NL80211_RXMGMT_FLAG_EXTERNAL_AUTH);
	kfree(mgmt_frame);
	return 0;
}

static s32
brcmf_notify_mgmt_tx_status(struct brcmf_if *ifp,
			    const struct brcmf_event_msg *e, void *data)
{
	struct brcmf_cfg80211_vif *vif = ifp->vif;
	u32 *packet_id = (u32 *)data;

	brcmf_dbg(INFO, "Enter: event %s (%d), status=%d\n",
		  brcmf_fweh_event_name(e->event_code), e->event_code,
		  e->status);

	if (!test_bit(BRCMF_MGMT_TX_SEND_FRAME, &vif->mgmt_tx_status) ||
	    (*packet_id != vif->mgmt_tx_id))
		return 0;

	if (e->event_code == BRCMF_E_MGMT_FRAME_TXSTATUS) {
		if (e->status == BRCMF_E_STATUS_SUCCESS)
			set_bit(BRCMF_MGMT_TX_ACK, &vif->mgmt_tx_status);
		else
			set_bit(BRCMF_MGMT_TX_NOACK, &vif->mgmt_tx_status);
	} else {
		set_bit(BRCMF_MGMT_TX_OFF_CHAN_COMPLETED, &vif->mgmt_tx_status);
	}

	complete(&vif->mgmt_tx);
	return 0;
}


static s32
brcmf_notify_rssi_change_ind(struct brcmf_if *ifp,
			     const struct brcmf_event_msg *e, void *data)
{

	struct brcmf_cfg80211_info *cfg = ifp->drvr->config;
	struct wl_event_data_rssi *value = (struct wl_event_data_rssi *)data;
	s32 rssi = 0;

	brcmf_dbg(INFO, "Enter: event %s (%d), status=%d\n",
		  brcmf_fweh_event_name(e->event_code), e->event_code,
		  e->status);

	if (!cfg->cqm_info.enable)
		return 0;

	rssi = ntohl(value->rssi);
	brcmf_dbg(TRACE, "rssi: %d, threshold: %d, send event(%s)\n",
		  rssi, cfg->cqm_info.rssi_threshold,
		  rssi > cfg->cqm_info.rssi_threshold ? "HIGH" : "LOW");

	cfg80211_cqm_rssi_notify(ifp->ndev,
				 (rssi > cfg->cqm_info.rssi_threshold ?
					NL80211_CQM_RSSI_THRESHOLD_EVENT_HIGH :
					NL80211_CQM_RSSI_THRESHOLD_EVENT_LOW),
				 rssi, GFP_KERNEL);
	return 0;
}

static s32
brcmf_notify_beacon_loss(struct brcmf_if *ifp,
			 const struct brcmf_event_msg *e, void *data)
{
	struct brcmf_cfg80211_info *cfg = ifp->drvr->config;
	struct brcmf_cfg80211_profile *profile = &ifp->vif->profile;
	struct cfg80211_bss *bss;
	struct net_device *ndev = ifp->ndev;

	brcmf_dbg(INFO, "Enter: event %s (%d), status=%d\n",
		  brcmf_fweh_event_name(e->event_code), e->event_code,
		  e->status);

	switch (ifp->drvr->settings->roamoff) {
	case BRCMF_ROAMOFF_EN_BCNLOST_MSG:
		/* On beacon loss event, Supplicant triggers new scan request
		 * with NL80211_SCAN_FLAG_FLUSH Flag set, but lost AP bss entry
		 * still remained as it is held by cfg as associated. Unlinking this
		 * current BSS from cfg cached bss list on beacon loss event here,
		 * would allow supplicant to receive new scanned entries
		 * without current bss and select new bss to trigger roam.
		 */
		bss = cfg80211_get_bss(cfg->wiphy, NULL, profile->bssid, 0, 0,
				       IEEE80211_BSS_TYPE_ANY, IEEE80211_PRIVACY_ANY);
		if (bss) {
			cfg80211_unlink_bss(cfg->wiphy, bss);
			cfg80211_put_bss(cfg->wiphy, bss);
		}
		cfg80211_cqm_beacon_loss_notify(cfg_to_ndev(cfg), GFP_KERNEL);
		break;
	case BRCMF_ROAMOFF_EN_DISCONNECT_EVT:
		brcmf_cfg80211_link_down(ifp->vif,
				WLAN_REASON_UNSPECIFIED,
				true);
		brcmf_cfg80211_init_prof(ndev_to_prof(ndev));
		if (ndev != cfg_to_ndev(cfg))
			complete(&cfg->vif_disabled);
		brcmf_net_setcarrier(ifp, false);
		break;
	case BRCMF_ROAMOFF_DISABLE:
		default:
			break;
		}

	return 0;
}

static void brcmf_cyw_register_event_handlers(struct brcmf_pub *drvr)
{
	brcmf_fweh_register(drvr, BRCMF_E_EXT_AUTH_REQ,
			    brcmf_cyw_notify_ext_auth_req);
	brcmf_fweh_register(drvr, BRCMF_E_EXT_AUTH_FRAME_RX,
			    brcmf_notify_auth_frame_rx);
	brcmf_fweh_register(drvr, BRCMF_E_MGMT_FRAME_TXSTATUS,
			    brcmf_notify_mgmt_tx_status);
	brcmf_fweh_register(drvr, BRCMF_E_MGMT_FRAME_OFFCHAN_DONE,
			    brcmf_notify_mgmt_tx_status);
	brcmf_fweh_register(drvr, BRCMF_E_RSSI,
			    brcmf_notify_rssi_change_ind);
	brcmf_fweh_register(drvr, BRCMF_E_BCNLOST_MSG,
			    brcmf_notify_beacon_loss);
	if (brcmf_feat_is_enabled(brcmf_get_ifp(drvr, 0), BRCMF_FEAT_TWT)) {
		brcmf_fweh_register(drvr, BRCMF_E_TWT_SETUP,
				    brcmf_notify_twt_event);
		brcmf_fweh_register(drvr, BRCMF_E_TWT_TEARDOWN,
				    brcmf_notify_twt_event);
	}

}

const struct brcmf_fwvid_ops brcmf_cyw_ops = {
	.set_sae_password = brcmf_cyw_set_sae_pwd,
	.alloc_fweh_info = brcmf_cyw_alloc_fweh_info,
	.activate_events = brcmf_cyw_activate_events,
	.get_cfg80211_ops = brcmf_cyw_get_cfg80211_ops,
	.register_event_handlers = brcmf_cyw_register_event_handlers,
};
