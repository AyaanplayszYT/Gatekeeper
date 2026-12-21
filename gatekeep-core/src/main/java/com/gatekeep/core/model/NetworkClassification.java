package com.gatekeep.core.model;

import java.time.Instant;
import java.util.Objects;

/**
 * Immutable classification result for an IP address returned by one or more detection providers.
 */
public record NetworkClassification(
        String ip,
        boolean vpn,
        boolean proxy,
        boolean tor,
        boolean datacenter,
        boolean mobile,
        boolean mixedNetwork,
        boolean uncertain,
        String asn,
        String isp,
        String organization,
        String countryCode,
        int riskScore,
        double confidence,
        String provider,
        Instant classifiedAt
) {
    public NetworkClassification {
        Objects.requireNonNull(ip, "ip");
        Objects.requireNonNull(provider, "provider");
        Objects.requireNonNull(classifiedAt, "classifiedAt");
        riskScore = Math.max(-1, Math.min(100, riskScore));
        confidence = Math.max(0.0, Math.min(1.0, confidence));
    }

    public boolean isAnyThreatFlag() {
        return vpn || proxy || tor || datacenter;
    }

    public String summary() {
        StringBuilder sb = new StringBuilder();
        if (vpn) sb.append("VPN ");
        if (proxy) sb.append("PROXY ");
        if (tor) sb.append("TOR ");
        if (datacenter) sb.append("DATACENTER ");
        if (mobile) sb.append("MOBILE ");
        if (mixedNetwork) sb.append("MIXED ");
        if (uncertain) sb.append("UNCERTAIN ");
        if (sb.isEmpty()) {
            sb.append("RESIDENTIAL/CLEAN");
        }
        if (asn != null && !asn.isBlank()) {
            sb.append("[").append(asn);
            if (isp != null && !isp.isBlank()) {
                sb.append(" ").append(isp);
            }
            sb.append("]");
        }
        return sb.toString().trim();
    }

    public static Builder builder(String ip, String provider) {
        return new Builder(ip, provider);
    }

    public static final class Builder {
        private final String ip;
        private final String provider;
        private boolean vpn;
        private boolean proxy;
        private boolean tor;
        private boolean datacenter;
        private boolean mobile;
        private boolean mixedNetwork;
        private boolean uncertain;
        private String asn;
        private String isp;
        private String organization;
        private String countryCode;
        private int riskScore = -1;
        private double confidence = 0.85;
        private Instant classifiedAt = Instant.now();

        private Builder(String ip, String provider) {
            this.ip = ip;
            this.provider = provider;
        }

        public Builder vpn(boolean vpn) { this.vpn = vpn; return this; }
        public Builder proxy(boolean proxy) { this.proxy = proxy; return this; }
        public Builder tor(boolean tor) { this.tor = tor; return this; }
        public Builder datacenter(boolean datacenter) { this.datacenter = datacenter; return this; }
        public Builder mobile(boolean mobile) { this.mobile = mobile; return this; }
        public Builder mixedNetwork(boolean mixedNetwork) { this.mixedNetwork = mixedNetwork; return this; }
        public Builder uncertain(boolean uncertain) { this.uncertain = uncertain; return this; }
        public Builder asn(String asn) { this.asn = asn; return this; }
        public Builder isp(String isp) { this.isp = isp; return this; }
        public Builder organization(String organization) { this.organization = organization; return this; }
        public Builder countryCode(String countryCode) { this.countryCode = countryCode; return this; }
        public Builder riskScore(int riskScore) { this.riskScore = riskScore; return this; }
        public Builder confidence(double confidence) { this.confidence = confidence; return this; }
        public Builder classifiedAt(Instant classifiedAt) { this.classifiedAt = classifiedAt; return this; }

        public NetworkClassification build() {
            return new NetworkClassification(
                    ip, vpn, proxy, tor, datacenter, mobile, mixedNetwork, uncertain,
                    asn, isp, organization, countryCode, riskScore, confidence, provider, classifiedAt
            );
        }
    }
}
