package com.gatekeep.core.provider;

import com.gatekeep.core.config.GatekeepConfig.ProviderSettings;
import com.gatekeep.core.model.NetworkClassification;
import com.gatekeep.core.model.ProviderResult;
import com.gatekeep.core.util.IpAddressUtil;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.time.Clock;
import java.util.Locale;

/**
 * Provider adapter for the proxycheck.io v2 API.
 */
public final class ProxyCheckProvider extends AbstractHttpProvider {

    public ProxyCheckProvider(ProviderSettings settings, int timeoutMs, HttpClient httpClient, Clock clock) {
        super("proxycheck", settings, timeoutMs, httpClient, clock);
    }

    @Override
    protected HttpRequest buildRequest(String normalizedIp) {
        String base = trimTrailingSlash(settings().endpointUrl().isBlank()
                ? "https://proxycheck.io/v2"
                : settings().endpointUrl());
        StringBuilder url = new StringBuilder(base)
                .append("/")
                .append(encode(normalizedIp))
                .append("?vpn=1&asn=1&risk=1");
        if (settings().hasApiKey()) {
            url.append("&key=").append(encode(settings().apiKey()));
        }
        return newRequestBuilder(url.toString()).build();
    }

    @Override
    protected ProviderResult parsePayload(String normalizedIp, int statusCode, JsonObject json) {
        String status = getStringOrNull(json, "status");
        if ("denied".equalsIgnoreCase(status)) {
            String message = getStringOrNull(json, "message");
            if (message != null && message.toLowerCase(Locale.ROOT).contains("limit")) {
                return new ProviderResult.RateLimited(name(), message, settings().cooldownSeconds());
            }
            return new ProviderResult.Failure(name(), message != null ? message : "Access denied");
        }
        if ("error".equalsIgnoreCase(status)) {
            return new ProviderResult.Failure(name(), getStringOrNull(json, "message"));
        }

        JsonObject ipObj = findIpObject(json, normalizedIp);
        if (ipObj == null) {
            return new ProviderResult.Failure(name(), "Missing IP entry in proxycheck response");
        }

        boolean proxyFlag = getBooleanOrFalse(ipObj, "proxy");
        String type = getStringOrNull(ipObj, "type");
        String typeLower = type == null ? "" : type.toLowerCase(Locale.ROOT);

        boolean tor = typeLower.contains("tor");
        boolean vpn = typeLower.contains("vpn");
        boolean datacenter = typeLower.contains("hosting")
                || typeLower.contains("datacenter")
                || typeLower.contains("server")
                || typeLower.contains("compromised");
        boolean proxy = proxyFlag && !vpn && !tor && !datacenter;
        if (typeLower.contains("socks") || typeLower.contains("http") || typeLower.contains("proxy")) {
            proxy = true;
        }
        boolean mobile = typeLower.contains("wireless") || typeLower.contains("mobile");

        String asn = IpAddressUtil.normalizeAsn(getStringOrNull(ipObj, "asn")).orElse(null);
        String isp = getStringOrNull(ipObj, "provider");
        String org = getStringOrNull(ipObj, "organisation");
        if (org == null) {
            org = getStringOrNull(ipObj, "organization");
        }
        String country = getStringOrNull(ipObj, "isocode");
        int risk = getIntOrDefault(ipObj, "risk", -1);

        boolean uncertain = "warning".equalsIgnoreCase(status) || (proxyFlag && risk >= 0 && risk < 30);

        NetworkClassification classification = NetworkClassification.builder(normalizedIp, name())
                .vpn(vpn)
                .proxy(proxy)
                .tor(tor)
                .datacenter(datacenter)
                .mobile(mobile)
                .uncertain(uncertain)
                .asn(asn)
                .isp(isp)
                .organization(org)
                .countryCode(country)
                .riskScore(risk)
                .confidence(risk >= 0 ? Math.max(0.5, risk / 100.0) : 0.85)
                .build();

        return new ProviderResult.Success(name(), classification);
    }

    private static JsonObject findIpObject(JsonObject root, String normalizedIp) {
        if (root.has(normalizedIp) && root.get(normalizedIp).isJsonObject()) {
            return root.getAsJsonObject(normalizedIp);
        }
        for (var entry : root.entrySet()) {
            String key = entry.getKey();
            JsonElement val = entry.getValue();
            if (!"status".equals(key) && !"message".equals(key) && !"node".equals(key)
                    && !"query time".equals(key) && val.isJsonObject()) {
                return val.getAsJsonObject();
            }
        }
        return null;
    }
}
