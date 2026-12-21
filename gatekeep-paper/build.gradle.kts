plugins {
    java
}

val paperVersion: String by project

dependencies {
    implementation(project(":gatekeep-core"))
    compileOnly("io.papermc.paper:paper-api:$paperVersion")

    testImplementation("io.papermc.paper:paper-api:$paperVersion")
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testImplementation("org.xerial:sqlite-jdbc:3.47.1.0")
}

tasks.processResources {
    val props = mapOf("version" to project.version.toString())
    inputs.properties(props)
    filteringCharset = "UTF-8"
    filesMatching("plugin.yml") {
        expand(props)
    }
}

tasks.jar {
    archiveBaseName.set("Gatekeep")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(project(":gatekeep-core").sourceSets.main.get().output)
}
