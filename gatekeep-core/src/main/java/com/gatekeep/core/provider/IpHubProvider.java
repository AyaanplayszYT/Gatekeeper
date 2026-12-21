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
 * Provider adapter for IPHub v2 API ({@code https://v2.api.iphub.info/ip/{ip}}).
 */
public final class IpHubProvider extends AbstractHttpProvider {

    public IpHubProvider(ProviderSettings settings, int timeoutMs, HttpClient httpClient, Clock clock) {
        super("iphub", settings, timeoutMs, httpClient, clock);
    }

    @Override
    protected boolean requiresApiKey() {
        return true;
    }

    @Override
    protected HttpRequest buildRequest(String normalizedIp) {
        String base = trimTrailingSlash(settings().endpointUrl().isBlank()
                ? "https://v2.api.iphub.info/ip"
                : settings().endpointUrl());
        return newRequestBuilder(base + "/" + encode(normalizedIp))
                .header("X-Key", settings().apiKey())
                .build();
    }

    @Override
    protected ProviderResult parsePayload(String normalizedIp, int statusCode, JsonObject json) {
        if (statusCode == 403 || statusCode == 401) {
            return new ProviderResult.Failure(name(), "Invalid IPHub API key (HTTP " + statusCode + ")");
        }
        int block = getIntOrDefault(json, "block", -1);
        if (block < 0) {
            String error = getStringOrNull(json, "error");
            return new ProviderResult.Failure(name(), error != null ? error : "Missing block field");
        }

        // block: 0 = residential/business, 1 = non-residential (datacenter/VPN/proxy), 2 = mixed residential & hosting
        boolean nonResidential = block == 1;
        boolean mixed = block == 2;

        int asnNum = getIntOrDefault(json, "asn", 0);
        String asn = asnNum > 0 ? "AS" + asnNum : null;
        String isp = getStringOrNull(json, "isp");
        String country = getStringOrNull(json, "countryCode");

        NetworkClassification classification = NetworkClassification.builder(normalizedIp, name())
                .vpn(nonResidential)
                .proxy(nonResidential)
                .datacenter(nonResidential || mixed)
                .mixedNetwork(mixed)
                .uncertain(mixed)
                .asn(asn != null ? IpAddressUtil.normalizeAsn(asn).orElse(asn) : null)
                .isp(isp)
                .countryCode(country)
                .confidence(mixed ? 0.50 : 0.85)
                .build();

        return new ProviderResult.Success(name(), classification);
    }
}
