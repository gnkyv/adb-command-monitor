package com.doubao.adbgatekeeper;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;

import java.net.Inet4Address;
import java.net.InetAddress;

/** 网络状态工具：仅读取本机 IPv4 地址，不申请定位或存储权限。 */
public final class NetworkUtils {

    private NetworkUtils() {
    }

    /**
     * 返回当前活动网络（Wi-Fi 或以太网）的非回环 IPv4 地址；无可用网络时返回 null。
     * 需要 ACCESS_NETWORK_STATE 普通权限。
     */
    public static String getLocalIPv4(Context context) {
        if (context == null) {
            return null;
        }
        ConnectivityManager cm = (ConnectivityManager)
                context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            return null;
        }
        Network network = cm.getActiveNetwork();
        if (network == null) {
            return null;
        }
        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
        if (caps == null) {
            return null;
        }
        // 仅取 Wi-Fi 或以太网地址；排除 VPN 与蜂窝网络，避免无 Wi-Fi 时误报不可达 IP。
        boolean preferred = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET);
        if (!preferred) {
            return null;
        }
        LinkProperties lp = cm.getLinkProperties(network);
        if (lp == null) {
            return null;
        }
        for (LinkAddress la : lp.getLinkAddresses()) {
            InetAddress addr = la.getAddress();
            if (addr instanceof Inet4Address && !addr.isLoopbackAddress()) {
                String host = addr.getHostAddress();
                if (host != null && !host.isEmpty()) {
                    return host;
                }
            }
        }
        return null;
    }
}
