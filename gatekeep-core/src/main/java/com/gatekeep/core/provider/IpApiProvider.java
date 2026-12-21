package com.gatekeep.core.provider;

import com.gatekeep.core.config.GatekeepConfig.ProviderSettings;
import com.gatekeep.core.model.NetworkClassification;
import com.gatekeep.core.model.ProviderResult;
import com.gatekeep.core.util.IpAddressUtil;
import com.google.gson.JsonObject;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.time.Clock;

/**
 * Provider adapter for ip-api.com (free HTTP or Pro HTTPS with API key).
 */
public final class IpApiProvider extends AbstractHttpProvider {

    public IpApiProvider(ProviderSettings settings, int timeoutMs, HttpClient httpClient, Clock clock) {
        super("ip-api", settings, timeoutMs, httpClient, clock);
    }

    @Override
    protected HttpRequest buildRequest(String normalizedIp) {
        String defaultBase = settings().hasApiKey()
                ? "https://pro.ip-api.com/json"
                : "http://ip-api.com/json";
        String base = trimTrailingSlash(settings().endpointUrl().isBlank()
                ? defaultBase
                : settings().endpointUrl());

        StringBuilder url = new StringBuilder(base)
                .append("/")
                .append(encode(normalizedIp))
                .append("?fields=status,message,countryCode,isp,org,as,mobile,proxy,hosting");
        if (settings().hasApiKey()) {
            url.append("&key=").append(encode(settings().apiKey()));
        }
        return newRequestBuilder(url.toString()).build();
    }

    @Override
    protected ProviderResult parsePayload(String normalizedIp, int statusCode, JsonObject json) {
        String status = getStringOrNull(json, "status");
        if (!"success".equalsIgnoreCase(status)) {
            String msg = getStringOrNull(json, "message");
            if (statusCode == 429 || (msg != null && msg.toLowerCase().contains("limit"))) {
                return new ProviderResult.RateLimited(name(), msg != null ? msg : "Rate limited", settings().cooldownSeconds());
            }
            return new ProviderResult.Failure(name(), msg != null ? msg : "Lookup failed");
        }

        boolean proxyOrVpn = getBooleanOrFalse(json, "proxy");
        boolean hosting = getBooleanOrFalse(json, "hosting");
        boolean mobile = getBooleanOrFalse(json, "mobile");

        String asField = getStringOrNull(json, "as");
        String asn = IpAddressUtil.normalizeAsn(asField).orElse(null);
        String isp = getStringOrNull(json, "isp");
        String org = getStringOrNull(json, "org");
        String country = getStringOrNull(json, "countryCode");

        // ip-api combines VPN/Proxy/Tor under "proxy" and datacenter under "hosting".
        NetworkClassification classification = NetworkClassification.builder(normalizedIp, name())
                .proxy(proxyOrVpn)
                .vpn(proxyOrVpn)
                .datacenter(hosting)
                .mobile(mobile)
                .asn(asn)
                .isp(isp)
                .organization(org)
                .countryCode(country)
                .confidence(0.80)
                .build();

        return new ProviderResult.Success(name(), classification);
    }
}
