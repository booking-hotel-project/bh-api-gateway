package ru.booking.hotel.gateway.filter;

import java.util.List;

import org.springframework.core.annotation.Order;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;

import reactor.core.publisher.Mono;

@Component
@Order(0x7FFFFFFF)
public class IdentityHeadersFilter implements WebFilter {

    private static final String USER_ID_HEADER = "X-User-Id";
    private static final String USER_ROLES_HEADER = "X-User-Roles";

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        ServerHttpRequest sanitized = exchange.getRequest()
                .mutate()
                .headers(headers -> {
                    headers.remove(USER_ID_HEADER);
                    headers.remove(USER_ROLES_HEADER);
                })
                .build();

        return ReactiveSecurityContextHolder.getContext()
                .map(SecurityContext::getAuthentication)
                .filter(JwtAuthenticationToken.class::isInstance)
                .cast(JwtAuthenticationToken.class)
                .map(authentication -> {
                    ServerHttpRequest.Builder builder = sanitized.mutate()
                            .header(USER_ID_HEADER, authentication.getToken().getSubject());
                    List<String> roles = authentication.getToken().getClaimAsStringList("roles");
                    if (roles != null && !roles.isEmpty()) {
                        builder.header(USER_ROLES_HEADER, String.join(",", roles));
                    }
                    return builder.build();
                })
                .defaultIfEmpty(sanitized)
                .flatMap(request -> chain.filter(exchange.mutate().request(request).build()));
    }
}
