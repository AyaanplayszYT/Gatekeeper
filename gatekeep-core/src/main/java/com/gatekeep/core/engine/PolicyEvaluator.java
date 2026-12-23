package com.gatekeep.core.engine;

import com.gatekeep.core.config.GatekeepConfig;
import com.gatekeep.core.config.GatekeepConfig.GeoMode;
import com.gatekeep.core.config.GatekeepConfig.Strictness;
import com.gatekeep.core.model.CheckAction;
import com.gatekeep.core.model.CheckDecision;
import com.gatekeep.core.model.NetworkClassification;
import com.gatekeep.core.util.IpAddressUtil;

import java.util.Locale;

/**
 * Pure policy evaluator that turns a {@link NetworkClassification} into an allow/block
 * {@link CheckDecision} without performing any I/O.
 */
public final class PolicyEvaluator {

    private PolicyEvaluator() {
    }

    public static CheckDecision evaluateClassification(
            NetworkClassification c,
            GatekeepConfig config,
            WhitelistManager whitelistManager,
            boolean fromCache,
            long latencyMs
    ) {
        return evaluateClassification(c, config, whitelistManager, fromCache, latencyMs, false);
    }

    public static CheckDecision evaluateClassification(
            NetworkClassification c,
            GatekeepConfig config,
            WhitelistManager whitelistManager,
            boolean fromCache,
            long latencyMs,
            boolean surgeTightened
    ) {
        // 1. Trusted ASN override
        if (c.asn() != null && whitelistManager.isAsnWhitelisted(c.asn())) {
            return decision(CheckAction.ALLOW_WHITELIST_ASN,
                    "Trusted ASN " + c.asn(), c, fromCache, latencyMs);
        }

        // 2. Trusted ISP / Organization keyword override (mobile, Starlink, unusual ISPs)
        if (matchesTrustedIsp(c, config)) {
            return decision(CheckAction.ALLOW_WHITELIST_ISP,
                    "Trusted ISP/organization override", c, fromCache, latencyMs);
        }

        // 3. Explicitly blocked ASN
        if (c.asn() != null && isBlockedAsn(c.asn(), config)) {
            return decision(CheckAction.BLOCK_ASN,
                    "Blocked ASN " + c.asn(), c, fromCache, latencyMs);
        }

        // 4. GeoIP country allow/block policy
        if (config.geoMode() != GeoMode.DISABLED) {
            String cc = c.countryCode() == null ? null : c.countryCode().trim().toUpperCase(Locale.ROOT);
            if (cc != null && !cc.isEmpty()) {
                if (config.geoMode() == GeoMode.BLOCK_LIST && config.geoCountries().contains(cc)) {
                    return decision(CheckAction.BLOCK_GEO,
                            "Country " + cc + " is restricted by GeoIP blocklist", c, fromCache, latencyMs);
                }
                if (config.geoMode() == GeoMode.ALLOW_LIST && !config.geoCountries().contains(cc)) {
                    return decision(CheckAction.BLOCK_GEO,
                            "Country " + cc + " is not in GeoIP allowlist", c, fromCache, latencyMs);
                }
            }
        }

        // 5. Never punish uncertain classifications when ignoreUncertain is enabled (unless STRICT)
        Strictness strictness = surgeTightened ? Strictness.STRICT : config.strictness();
        if (c.uncertain() && config.ignoreUncertain() && strictness != Strictness.STRICT) {
            return decision(CheckAction.ALLOW_UNCERTAIN,
                    "Uncertain classification allowed (" + c.provider() + ")", c, fromCache, latencyMs);
        }

        // 6. Tor exit-node check
        if (config.detectTor() && c.tor()) {
            return decision(CheckAction.BLOCK_TOR,
                    "Tor exit node detected via " + c.provider(), c, fromCache, latencyMs);
        }

        // 7. VPN check
        if (config.detectVpn() && c.vpn()) {
            if (strictness == Strictness.LENIENT && (c.confidence() < 0.60 || c.uncertain())) {
                return decision(CheckAction.ALLOW_UNCERTAIN,
                        "Low-confidence VPN signal allowed under lenient policy", c, fromCache, latencyMs);
            }
            return decision(CheckAction.BLOCK_VPN,
                    "VPN detected via " + c.provider(), c, fromCache, latencyMs);
        }

        // 8. Proxy check
        if (config.detectProxy() && c.proxy()) {
            if (strictness == Strictness.LENIENT && (c.confidence() < 0.60 || c.uncertain())) {
                return decision(CheckAction.ALLOW_UNCERTAIN,
                        "Low-confidence proxy signal allowed under lenient policy", c, fromCache, latencyMs);
            }
            return decision(CheckAction.BLOCK_PROXY,
                    "Proxy detected via " + c.provider(), c, fromCache, latencyMs);
        }

        // 9. Datacenter / Hosting check with mobile & mixed-residential safeguards
        if (config.detectDatacenter() && c.datacenter()) {
            if (c.mobile() && config.allowMobileNetworks()) {
                return decision(CheckAction.ALLOW_MOBILE_OVERRIDE,
                        "Mobile carrier network allowed", c, fromCache, latencyMs);
            }
            if (c.mixedNetwork() && config.allowMixedResidential() && strictness != Strictness.STRICT) {
                return decision(CheckAction.ALLOW_UNCERTAIN,
                        "Mixed residential/hosting network allowed", c, fromCache, latencyMs);
            }
            if (strictness == Strictness.LENIENT && c.confidence() < 0.85) {
                return decision(CheckAction.ALLOW_UNCERTAIN,
                        "Datacenter signal below lenient threshold", c, fromCache, latencyMs);
            }
            return decision(CheckAction.BLOCK_DATACENTER,
                    "Datacenter/hosting IP detected via " + c.provider(), c, fromCache, latencyMs);
        }

        // 10. Optional risk score threshold (e.g. proxycheck risk >= maxRiskScore)
        if (config.maxRiskScore() >= 0 && c.riskScore() >= config.maxRiskScore()) {
            return decision(CheckAction.BLOCK_RISK_SCORE,
                    "Risk score " + c.riskScore() + " >= threshold " + config.maxRiskScore(),
                    c, fromCache, latencyMs);
        }

        return decision(CheckAction.ALLOW_CLEAN,
                "Clean network via " + c.provider(), c, fromCache, latencyMs);
    }

    private static boolean matchesTrustedIsp(NetworkClassification c, GatekeepConfig config) {
        if (config.trustedIspKeywords().isEmpty()) {
            return false;
        }
        String isp = c.isp() == null ? "" : c.isp().toLowerCase(Locale.ROOT);
        String org = c.organization() == null ? "" : c.organization().toLowerCase(Locale.ROOT);
        for (String keyword : config.trustedIspKeywords()) {
            if (keyword == null || keyword.isBlank()) {
                continue;
            }
            String k = keyword.trim().toLowerCase(Locale.ROOT);
            if (isp.contains(k) || org.contains(k)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isBlockedAsn(String rawAsn, GatekeepConfig config) {
        if (config.blockedAsns().isEmpty()) {
            return false;
        }
        return IpAddressUtil.normalizeAsn(rawAsn)
                .map(norm -> config.blockedAsns().stream()
                        .map(a -> IpAddressUtil.normalizeAsn(a).orElse(""))
                        .anyMatch(norm::equals))
                .orElse(false);
    }

    private static CheckDecision decision(
            CheckAction action,
            String reason,
            NetworkClassification c,
            boolean fromCache,
            long latencyMs
    ) {
        return new CheckDecision(action.isAllowed(), action, reason, c, fromCache, latencyMs);
    }
}
