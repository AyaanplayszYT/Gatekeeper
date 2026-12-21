package com.gatekeep.paper.platform;

/**
 * Supported server software platforms detected by the Gatekeep bootloader.
 */
public enum PlatformType {
    FOLIA("Folia", true),
    PURPUR("Purpur", true),
    PAPER("Paper", true),
    SPIGOT("Spigot", false),
    CRAFTBUKKIT("CraftBukkit", false),
    BUKKIT("Bukkit", false);

    private final String displayName;
    private final boolean paperCompatible;

    PlatformType(String displayName, boolean paperCompatible) {
        this.displayName = displayName;
        this.paperCompatible = paperCompatible;
    }

    public String displayName() {
        return displayName;
    }

    public boolean isPaperCompatible() {
        return paperCompatible;
    }
}
