package net.hugmesh.gateway.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.YamlPropertiesFactoryBean;
import org.springframework.core.io.ClassPathResource;

import java.util.Properties;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * hugmesh-gateway#80: springdoc is on the classpath through hugmesh-commons and serves
 * {@code /v3/api-docs} and {@code /swagger-ui} to every authenticated caller unless switched off.
 * The gateway's own OpenAPI document lists its internal revocation API, so a plain
 * {@code ROLE_USER} must not be able to fetch it. Both springdoc endpoints stay off in the shipped
 * configuration; turning one back on has to be a deliberate edit that breaks this test.
 */
class ApiDocsDisabledTest {

    private static Properties shipped() {
        YamlPropertiesFactoryBean yaml = new YamlPropertiesFactoryBean();
        yaml.setResources(new ClassPathResource("application.yml"));
        Properties p = yaml.getObject();
        assertThat(p).as("application.yml must load").isNotNull();
        return p;
    }

    @Test
    void apiDocsEndpointIsDisabled() {
        assertThat(shipped().getProperty("springdoc.api-docs.enabled")).isEqualTo("false");
    }

    @Test
    void swaggerUiIsDisabled() {
        assertThat(shipped().getProperty("springdoc.swagger-ui.enabled")).isEqualTo("false");
    }
}
