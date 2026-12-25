package ru.booking.hotel.gateway.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.cors.CorsConfiguration;

class SecurityConfigTest {

    @Test
    void configuresCorsForLocalFrontend() {
        SecurityConfig config = new SecurityConfig();

        CorsConfiguration cors = config.corsConfigurationSource()
                .getCorsConfiguration(
                        MockServerWebExchange.from(
                                MockServerHttpRequest.get("/").build()));

        assertEquals(
                java.util.List.of("http://localhost:*", "http://127.0.0.1:*"),
                cors.getAllowedOriginPatterns()
        );
        assertTrue(cors.getAllowedMethods().contains("PATCH"));
    }
}
