package com.spring.security.config;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.github.bucket4j.Bucket;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

@Component
public class RateLimitingFilter extends OncePerRequestFilter {
    @Value("${app.rate-limit.trusted-proxies:}")
    private String trustedProxiesCsv;

    private Set<String> trustedProxies;

    @PostConstruct
    void init() {
        trustedProxies = trustedProxiesCsv.isBlank()
                ? Set.of()
                : Arrays.stream(trustedProxiesCsv.split(","))
                .map(String::trim).filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
    }

    private final Cache<String, Bucket> buckets = Caffeine.newBuilder()
            .maximumSize(10000)
            .expireAfterAccess(1, TimeUnit.HOURS)
            .build();

    private Bucket newBucket() {
        return Bucket.builder()
                .addLimit(limit -> limit.capacity(10).refillGreedy(10, Duration.ofMinutes(1)))
                .build();
    }
    public void clearBuckets() {
        buckets.invalidateAll();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String path = request.getRequestURI();
        String ip = resolveClientIp(request);
        boolean isRateLimited = path.equals("/api/auth/login") || path.equals("/api/auth/register") || path.equals("/api/auth/resend-verification");

        if (isRateLimited) {

            Bucket bucket = buckets.get(ip, key -> newBucket());

            if (!bucket.tryConsume(1)) {
                response.setStatus(429);
                response.setContentType("application/json");
                response.setHeader("Retry-After", "60");
                response.getWriter().write(
                        "{\"success\":false,\"error\":\"Too Many Requests\",\"message\":\"Try again in a minute.\"}"
                );
                return;
            }
        }

        filterChain.doFilter(request, response);
    }

    private String resolveClientIp(HttpServletRequest request) {
        String remote = request.getRemoteAddr();
        if (trustedProxies.contains(remote)) {
            String xff = request.getHeader("X-Forwarded-For");
            if (xff != null && !xff.isBlank()) {
                return xff.split(",")[0].trim();   // leftmost = original client
            }
        }
        return remote;
    }
}
