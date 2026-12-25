package ru.booking.hotel.gateway.config;

import java.nio.charset.StandardCharsets;
import java.util.List;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.oauth2.server.resource.authentication.ReactiveJwtAuthenticationConverterAdapter;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.reactive.CorsConfigurationSource;
import org.springframework.web.cors.reactive.UrlBasedCorsConfigurationSource;
import org.springframework.web.server.ServerWebExchange;

import reactor.core.publisher.Mono;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

    @Bean
    SecurityWebFilterChain securityWebFilterChain(
            ServerHttpSecurity http,
            ReactiveJwtDecoder jwtDecoder,
            Converter<Jwt, Mono<AbstractAuthenticationToken>> jwtAuthenticationConverter) {
        return http
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .httpBasic(ServerHttpSecurity.HttpBasicSpec::disable)
                .formLogin(ServerHttpSecurity.FormLoginSpec::disable)
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))
                .authorizeExchange(exchanges -> exchanges
                        .pathMatchers(HttpMethod.OPTIONS).permitAll()
                        .pathMatchers("/actuator/health", "/actuator/info").permitAll()
                        .pathMatchers(
                                "/api/v1/booking/internal/**",
                                "/api/v1/inventory/internal/**"
                        ).denyAll()
                        .pathMatchers(
                                "/swagger-ui.html",
                                "/swagger-ui/**",
                                "/v3/api-docs/**",
                                "/openapi/**",
                                "/webjars/**"
                        ).permitAll()
                        .pathMatchers(
                                "/api/v1/user/auth/login",
                                "/api/v1/user/auth/register",
                                "/api/v1/user/auth/refresh"
                        ).permitAll()
                        .pathMatchers("/api/v1/user/me").authenticated()
                        .pathMatchers(HttpMethod.POST, "/api/v1/user/staff").hasRole("ADMIN")
                        .pathMatchers(
                                HttpMethod.GET,
                                "/api/v1/inventory/availability",
                                "/api/v1/inventory/room-types",
                                "/api/v1/inventory/room-types/**",
                                "/api/v1/inventory/rate-plans",
                                "/api/v1/inventory/rate-plans/**"
                        ).permitAll()
                        .pathMatchers(
                                HttpMethod.GET,
                                "/api/v1/inventory/room-units",
                                "/api/v1/inventory/room-units/**"
                        ).hasAnyRole("MANAGER", "ADMIN", "HOUSEKEEPING", "MAINTENANCE")
                        .pathMatchers(HttpMethod.GET, "/api/v1/inventory/inventory-days")
                        .hasAnyRole("MANAGER", "ADMIN")
                        .pathMatchers("/api/v1/inventory/reports/**")
                        .hasAnyRole("MANAGER", "ADMIN")
                        .pathMatchers(HttpMethod.PATCH, "/api/v1/inventory/room-units/*/status")
                        .hasAnyRole("MANAGER", "ADMIN", "HOUSEKEEPING", "MAINTENANCE")
                        .pathMatchers(HttpMethod.POST, "/api/v1/inventory/**")
                        .hasAnyRole("MANAGER", "ADMIN")
                        .pathMatchers(HttpMethod.PUT, "/api/v1/inventory/**")
                        .hasAnyRole("MANAGER", "ADMIN")
                        .pathMatchers(HttpMethod.PATCH, "/api/v1/inventory/**")
                        .hasAnyRole("MANAGER", "ADMIN")
                        .pathMatchers(HttpMethod.DELETE, "/api/v1/inventory/**")
                        .hasAnyRole("MANAGER", "ADMIN")
                        .pathMatchers("/api/v1/booking/reports/**")
                        .hasAnyRole("MANAGER", "ADMIN")
                        .pathMatchers("/api/v1/booking/staff/**")
                        .hasAnyRole("MANAGER", "ADMIN")
                        .pathMatchers("/api/v1/booking/**")
                        .authenticated()
                        .pathMatchers("/api/v1/payment/webhook")
                        .permitAll()
                        .pathMatchers("/api/v1/payment/mock/**")
                        .authenticated()
                        .pathMatchers("/api/v1/payment/staff/**")
                        .hasAnyRole("MANAGER", "ADMIN")
                        .pathMatchers("/api/v1/payment/**")
                        .authenticated()
                        .pathMatchers("/api/v1/notification/**")
                        .hasAnyRole("MANAGER", "ADMIN")
                        .pathMatchers(HttpMethod.GET, "/api/v1/reviews/my")
                        .authenticated()
                        .pathMatchers(
                                HttpMethod.GET,
                                "/api/v1/reviews",
                                "/api/v1/reviews/rating",
                                "/api/v1/reviews/*"
                        ).permitAll()
                        .pathMatchers(HttpMethod.PATCH, "/api/v1/reviews/*/moderation")
                        .hasAnyRole("MANAGER", "ADMIN")
                        .pathMatchers("/api/v1/reviews/**")
                        .authenticated()
                        .pathMatchers("/api/v1/housekeeping/**")
                        .hasAnyRole("MANAGER", "ADMIN", "HOUSEKEEPING")
                        .pathMatchers("/api/v1/maintenance/**")
                        .hasAnyRole("MANAGER", "ADMIN", "MAINTENANCE")
                        .pathMatchers("/api/v1/audit/**")
                        .hasRole("ADMIN")
                        .pathMatchers("/api/v1/user/users/**", "/api/v1/user/roles/**")
                        .hasAnyRole("MANAGER", "ADMIN")
                        .pathMatchers("/api/**")
                        .authenticated()
                        .anyExchange()
                        .permitAll())
                .oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> jwt
                        .jwtDecoder(jwtDecoder)
                        .jwtAuthenticationConverter(jwtAuthenticationConverter)))
                .exceptionHandling(handling -> handling
                        .authenticationEntryPoint((exchange, exception) ->
                                writeError(exchange, HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "Authentication required"))
                        .accessDeniedHandler((exchange, exception) ->
                                writeError(exchange, HttpStatus.FORBIDDEN, "FORBIDDEN", "Access denied")))
                .build();
    }

    @Bean
    ReactiveJwtDecoder jwtDecoder(@Value("${app.jwt.secret}") String secret) {
        SecretKey key = new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        NimbusReactiveJwtDecoder decoder = NimbusReactiveJwtDecoder.withSecretKey(key)
                .macAlgorithm(MacAlgorithm.HS256)
                .build();

        OAuth2TokenValidator<Jwt> typeValidator = jwt -> {
            String type = jwt.getClaimAsString("type");
            if ("ACCESS_TOKEN".equals(type)) {
                return OAuth2TokenValidatorResult.success();
            }
            return OAuth2TokenValidatorResult.failure(
                    new OAuth2Error("invalid_token", "Not an access token", null)
            );
        };

        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefault(),
                typeValidator
        ));

        return decoder;
    }

    @Bean
    Converter<Jwt, Mono<AbstractAuthenticationToken>> jwtAuthenticationConverter() {
        JwtGrantedAuthoritiesConverter authoritiesConverter = new JwtGrantedAuthoritiesConverter();
        authoritiesConverter.setAuthoritiesClaimName("roles");
        authoritiesConverter.setAuthorityPrefix("ROLE_");

        JwtAuthenticationConverter jwtConverter = new JwtAuthenticationConverter();
        jwtConverter.setJwtGrantedAuthoritiesConverter(authoritiesConverter);

        return new ReactiveJwtAuthenticationConverterAdapter(jwtConverter);
    }

    @Bean
    CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOriginPatterns(List.of("http://localhost:*", "http://127.0.0.1:*"));
        configuration.setAllowedMethods(List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
        configuration.setAllowedHeaders(List.of("*"));
        configuration.setExposedHeaders(List.of("X-User-Id"));
        configuration.setAllowCredentials(true);
        configuration.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }

    private Mono<Void> writeError(
            ServerWebExchange exchange,
            HttpStatus status,
            String code,
            String message) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(HttpStatusCode.valueOf(status.value()));
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        byte[] body = ("{\"code\":\"" + code + "\",\"message\":\"" + message + "\"}")
                .getBytes(StandardCharsets.UTF_8);
        DataBuffer buffer = response.bufferFactory().wrap(body);
        return response.writeWith(Mono.just(buffer));
    }
}
