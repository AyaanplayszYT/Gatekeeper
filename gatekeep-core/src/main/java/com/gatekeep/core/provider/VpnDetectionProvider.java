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
 * Provider adapter for VPNDetection ({@code https://api.vpndetection.io/{ip}}).
 * <p>
 * Works without an API key; a free key from
 * <a href="https://vpndetection.io/?utm_source=github&amp;utm_medium=referral&amp;utm_campaign=integration-gatekeeper">vpndetection.io</a>
 * keeps {@code is_vpn} answered on every lookup. An answer without {@code is_vpn} and no other flag set has
 * no VPN verdict, so it is reported as unavailable and the next provider is asked, rather than reading as
 * clean. The proxy and hosting flags come back only for a paid key.
 */
public final class VpnDetectionProvider extends AbstractHttpProvider {

    private static final String[] PROXY_FLAGS = {
            "is_relay", "is_resproxy", "is_dcproxy", "is_mobproxy", "is_pubproxy", "is_ispproxy"
    };

    public VpnDetectionProvider(ProviderSettings settings, int timeoutMs, HttpClient httpClient, Clock clock) {
        super("vpndetection", settings, timeoutMs, httpClient, clock);
    }

    @Override
    protected HttpRequest buildRequest(String normalizedIp) {
        String base = trimTrailingSlash(settings().endpointUrl().isBlank()
                ? "https://api.vpndetection.io"
                : settings().endpointUrl());
        HttpRequest.Builder builder = newRequestBuilder(base + "/" + encode(normalizedIp));
        if (settings().hasApiKey()) {
            builder.header("Authorization", "Bearer " + settings().apiKey());
        }
        return builder.build();
    }

    @Override
    protected ProviderResult parsePayload(String normalizedIp, int statusCode, JsonObject json) {
        String error = getStringOrNull(json, "error");
        if (error != null || statusCode >= 400) {
            return new ProviderResult.Failure(name(), error != null ? error : "HTTP " + statusCode);
        }

        boolean vpn = getBooleanOrFalse(json, "is_vpn");
        boolean tor = getBooleanOrFalse(json, "is_tor");
        boolean proxy = false;
        for (String flag : PROXY_FLAGS) {
            proxy |= getBooleanOrFalse(json, flag);
        }
        boolean datacenter = getBooleanOrFalse(json, "is_hosting");

        if (!json.has("is_vpn") && !tor && !proxy && !datacenter) {
            return new ProviderResult.Unavailable(name(),
                    "No VPN verdict without an API key (set providers.vpndetection.api-key)");
        }

        JsonObject asnObject = json.has("asn") && json.get("asn").isJsonObject()
                ? json.getAsJsonObject("asn")
                : new JsonObject();
        JsonObject location = json.has("location") && json.get("location").isJsonObject()
                ? json.getAsJsonObject("location")
                : new JsonObject();

        String asn = IpAddressUtil.normalizeAsn(getStringOrNull(asnObject, "asn")).orElse(null);
        String org = getStringOrNull(asnObject, "name");
        String country = getStringOrNull(location, "country");

        NetworkClassification classification = NetworkClassification.builder(normalizedIp, name())
                .vpn(vpn)
                .proxy(proxy)
                .tor(tor)
                .datacenter(datacenter)
                .asn(asn)
                .isp(org)
                .organization(org)
                .countryCode(country)
                .confidence(0.90)
                .build();

        return new ProviderResult.Success(name(), classification);
    }
}
