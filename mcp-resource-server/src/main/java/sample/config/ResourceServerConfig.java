/*
 * Copyright 2020-2025 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package sample.config;

import org.springframework.http.HttpMethod;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import sample.server.resource.metadata.OAuth2ProtectedResourceMetadataEndpointFilter;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.preauth.AbstractPreAuthenticatedProcessingFilter;

import java.util.List;

import static org.springframework.security.config.Customizer.withDefaults;

/**
 * @author Joe Grandja
 */
@EnableWebSecurity
@Configuration(proxyBeanMethods = false)
public class ResourceServerConfig {

	// @formatter:off
	@Bean
	public SecurityFilterChain securityFilterChain(
			HttpSecurity http,
			OAuth2ProtectedResourceMetadataEndpointFilter metadataEndpointFilter,
			AuthenticationEntryPoint authenticationEntryPoint) throws Exception {

		http
			.authorizeHttpRequests(authorize ->
				authorize
					.requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
					.requestMatchers("/sse", "/mcp/message").authenticated()
					.requestMatchers("/messages/**").hasAuthority("SCOPE_message.read")
			)
			.oauth2ResourceServer(resourceServer ->
				resourceServer
					.jwt(withDefaults())
					.authenticationEntryPoint(authenticationEntryPoint)
			)
			.cors(withDefaults())
			.csrf(csrf -> csrf.disable())
			.addFilterBefore(metadataEndpointFilter, AbstractPreAuthenticatedProcessingFilter.class);

		return http.build();
	}
	// @formatter:on

	@Bean
	public CorsConfigurationSource corsConfigurationSource() {
		CorsConfiguration config = new CorsConfiguration();

		// adjust for your frontend
		config.setAllowedOrigins(List.of("http://localhost:6274"));
		config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
		config.setAllowedHeaders(List.of("Authorization", "Content-Type", "mcp-protocol-version", "Mcp-Protocol-Version"));
		config.setAllowCredentials(true);

		UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
		source.registerCorsConfiguration("/**", config);
		return source;
	}
}