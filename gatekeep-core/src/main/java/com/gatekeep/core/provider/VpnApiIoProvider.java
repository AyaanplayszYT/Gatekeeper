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
 * Provider adapter for vpnapi.io ({@code https://vpnapi.io/api/{ip}?key=...}).
 */
public final class VpnApiIoProvider extends AbstractHttpProvider {

    public VpnApiIoProvider(ProviderSettings settings, int timeoutMs, HttpClient httpClient, Clock clock) {
        super("vpnapi.io", settings, timeoutMs, httpClient, clock);
    }

    @Override
    protected boolean requiresApiKey() {
        return true;
    }

    @Override
    protected HttpRequest buildRequest(String normalizedIp) {
        String base = trimTrailingSlash(settings().endpointUrl().isBlank()
                ? "https://vpnapi.io/api"
                : settings().endpointUrl());
        return newRequestBuilder(base + "/" + encode(normalizedIp) + "?key=" + encode(settings().apiKey()))
                .build();
    }

    @Override
    protected ProviderResult parsePayload(String normalizedIp, int statusCode, JsonObject json) {
        String message = getStringOrNull(json, "message");
        if (message != null && !json.has("security")) {
            if (message.toLowerCase().contains("limit") || message.toLowerCase().contains("exceeded")) {
                return new ProviderResult.RateLimited(name(), message, settings().cooldownSeconds());
            }
            return new ProviderResult.Failure(name(), message);
        }

        JsonObject security = json.has("security") && json.get("security").isJsonObject()
                ? json.getAsJsonObject("security")
                : new JsonObject();
        JsonObject network = json.has("network") && json.get("network").isJsonObject()
                ? json.getAsJsonObject("network")
                : new JsonObject();
        JsonObject location = json.has("location") && json.get("location").isJsonObject()
                ? json.getAsJsonObject("location")
                : new JsonObject();

        boolean vpn = getBooleanOrFalse(security, "vpn");
        boolean proxy = getBooleanOrFalse(security, "proxy");
        boolean tor = getBooleanOrFalse(security, "tor");
        boolean relay = getBooleanOrFalse(security, "relay");

        String asn = IpAddressUtil.normalizeAsn(getStringOrNull(network, "autonomous_system_number")).orElse(null);
        String org = getStringOrNull(network, "autonomous_system_organization");
        String country = getStringOrNull(location, "country_code");

        NetworkClassification classification = NetworkClassification.builder(normalizedIp, name())
                .vpn(vpn)
                .proxy(proxy || relay)
                .tor(tor)
                .asn(asn)
                .isp(org)
                .organization(org)
                .countryCode(country)
                .confidence(0.90)
                .build();

        return new ProviderResult.Success(name(), classification);
    }
}
