plugins {
    `java-library`
}

dependencies {
    api("com.google.code.gson:gson:2.14.0")
    api("org.slf4j:slf4j-api:2.0.17")

    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testImplementation("org.xerial:sqlite-jdbc:3.47.1.0")
}
