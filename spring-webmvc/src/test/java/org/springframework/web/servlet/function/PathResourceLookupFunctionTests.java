/*
 * Copyright 2002-2020 the original author or authors.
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

package org.springframework.web.servlet.function;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.Optional;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.web.servlet.handler.PathPatternsTestUtils;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Arjen Poutsma
 */
class PathResourceLookupFunctionTests {

	@Test
	void normal() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/servlet/function/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		ServerRequest request = initRequest("GET", "/resources/response.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isTrue();

		File expected = new ClassPathResource("response.txt", getClass()).getFile();
		assertThat(result.get().getFile()).isEqualTo(expected);
	}

	@Test
	void subPath() throws Exception {
		ClassPathResource location = new ClassPathResource("org/springframework/web/servlet/function/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		ServerRequest request = initRequest("GET", "/resources/child/response.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isTrue();

		File expected = new ClassPathResource("org/springframework/web/servlet/function/child/response.txt").getFile();
		assertThat(result.get().getFile()).isEqualTo(expected);
	}

	@Test
	void notFound() {
		ClassPathResource location = new ClassPathResource("org/springframework/web/reactive/function/server/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);
		ServerRequest request = initRequest("GET", "/resources/foo.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result.isPresent()).isFalse();
	}

	@Test
	void composeResourceLookupFunction() throws Exception {
		ClassPathResource defaultResource = new ClassPathResource("response.txt", getClass());

		Function<ServerRequest, Optional<Resource>> lookupFunction =
				new PathResourceLookupFunction("/resources/**",
						new ClassPathResource("org/springframework/web/servlet/function/"));

		Function<ServerRequest, Optional<Resource>> customLookupFunction =
				lookupFunction.andThen((Optional<Resource> optionalResource) -> {
					if (optionalResource.isPresent()) {
						return optionalResource;
					}
					else {
						return Optional.of(defaultResource);
					}
				});

		ServerRequest request = initRequest("GET", "/resources/foo");

		Optional<Resource> result = customLookupFunction.apply(request);
		assertThat(result.isPresent()).isTrue();

		assertThat(result.get().getFile()).isEqualTo(defaultResource.getFile());
	}

	@Test  // CVE-2025-41242
	void fileSystemResourceLocationWithTraversalRevealedByDecodingNonAsciiCharacters(@TempDir Path tempDir) throws Exception {
		Files.write(tempDir.resolve("secret.txt"), "secret".getBytes(StandardCharsets.UTF_8));
		Path location = Files.createDirectory(tempDir.resolve("static"));
		Files.write(location.resolve("response.txt"), "public".getBytes(StandardCharsets.UTF_8));

		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**",
				new FileSystemResource(location.toString() + "/"));

		// A legitimate resource under the location is still served
		assertThat(function.apply(initRequest("GET", "/resources/response.txt"))).isPresent();

		// U+012E and U+012F must not be truncated to '.' and '/' while decoding
		// the path for the location, after it has passed validation.
		for (String path : Arrays.asList(
				"ĮĮįsecret%2Etxt",
				"sub/../%25C4%25AE%25C4%25AE%25C4%25AFsecret%25252Etxt",
				"sub/%2e%2e/%25C4%25AE%25C4%25AE%25C4%25AFsecret%25252Etxt",
				"sub/%252e%252e/%25C4%25AE%25C4%25AE%25C4%25AFsecret%25252Etxt")) {

			Optional<Resource> result = function.apply(initRequest("GET", "/resources/" + path));
			assertThat(result).as(path).isNotPresent();
		}
	}

	@Test  // CVE-2025-41242
	void fileSystemResourceLocationWithWebInfRevealedByDecodingNonAsciiCharacters(@TempDir Path tempDir) throws Exception {
		Path location = Files.createDirectory(tempDir.resolve("static"));
		Files.write(Files.createDirectory(location.resolve("WEB-INF")).resolve("web.xml"),
				"secret".getBytes(StandardCharsets.UTF_8));
		Files.write(Files.createDirectory(location.resolve("META-INF")).resolve("secret.txt"),
				"secret".getBytes(StandardCharsets.UTF_8));

		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**",
				new FileSystemResource(location.toString() + "/"));

		// U+0157 and U+014D must not be truncated to 'W' and 'M' while decoding
		// the path for the location, after it has passed validation.
		for (String path : Arrays.asList(
				"ŗEB-INF/web.xm%6C",
				"ŗEB-INF%2Fweb.xml",
				"ōETA-INF/secret.tx%74")) {

			Optional<Resource> result = function.apply(initRequest("GET", "/resources/" + path));
			assertThat(result).as(path).isNotPresent();
		}
	}

	@Test  // CVE-2025-41242
	void fileSystemResourceLocationWithEncodedNonAsciiFilename(@TempDir Path tempDir) throws Exception {
		Path location = Files.createDirectory(tempDir.resolve("static"));
		Path file = location.resolve(" śpřìńġ.txt");
		Files.write(file, "spring".getBytes(StandardCharsets.UTF_8));

		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**",
				new FileSystemResource(location.toString() + "/"));

		for (String path : Arrays.asList(
				"%20śpřìńġ.txt",
				"%20%C5%9Bp%C5%99%C3%AC%C5%84%C4%A1.txt")) {

			Optional<Resource> result = function.apply(initRequest("GET", "/resources/" + path));
			assertThat(result).as(path).isPresent();
			assertThat(result.get().getFile()).isEqualTo(file.toFile());
		}
	}

	@Test  // CVE-2025-41242
	void relativePathDecodedForNonUrlResource() {
		TestClassPathResource location = new TestClassPathResource("org/springframework/web/servlet/function/");
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", location);

		function.apply(initRequest("GET", "/resources/T%C5%8Dky%C5%8D"));
		assertThat(location.getSavedRelativePath()).isEqualTo("Tōkyō");

		function.apply(initRequest("GET", "/resources/%20śpřìńġ"));
		assertThat(location.getSavedRelativePath()).isEqualTo(" śpřìńġ");

		// U+012E and U+012F must not be truncated to '.' and '/'
		function.apply(initRequest("GET", "/resources/ĮĮįsecret%2Etxt"));
		assertThat(location.getSavedRelativePath()).isEqualTo("ĮĮįsecret.txt");

		// U+0157 must not be truncated to 'W'
		function.apply(initRequest("GET", "/resources/ŗEB-INF/web.xm%6C"));
		assertThat(location.getSavedRelativePath()).isEqualTo("ŗEB-INF/web.xml");
	}

	@Test  // gh-33689
	void encodedPathWithinLocation() throws Exception {
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", fileSystemLocation());
		ServerRequest request = initRequest("GET", "/resources/response.txt");

		Optional<Resource> result = function.apply(request);
		assertThat(result).isPresent();

		File expected = new ClassPathResource("child/response.txt", getClass()).getFile();
		assertThat(result.get().getFile().getCanonicalFile()).isEqualTo(expected.getCanonicalFile());
	}

	@ParameterizedTest  // gh-33689
	@ValueSource(strings = {
			"..%2Fresponse.txt",
			"%2E%2E%2Fresponse.txt",
			"test%2F..%2F..%2Fresponse.txt",
			"..%252Fresponse.txt",
			"%252E%252E%252Fresponse.txt",
			"%2E%2E%252Fresponse.txt",
			"%2F%2F%2E%2E%2F%2F%2E%2E%2Ffunction%2Fresponse.txt"
	})
	void encodedTraversalPathIsRejected(String requestPath) throws Exception {
		PathResourceLookupFunction function = new PathResourceLookupFunction("/resources/**", fileSystemLocation());
		ServerRequest request = initRequest("GET", "/resources/" + requestPath);

		assertThat(function.apply(request)).isEmpty();
	}

	private static Resource fileSystemLocation() throws Exception {
		File dir = new ClassPathResource("org/springframework/web/servlet/function/child/").getFile();
		return new FileSystemResource(dir.getPath() + "/");
	}

	private ServerRequest initRequest(String httpMethod, String requestUri) {
		return new DefaultServerRequest(
				PathPatternsTestUtils.initRequest(httpMethod, requestUri, true),
				Collections.emptyList());
	}


	private static class TestClassPathResource extends ClassPathResource {

		private String relativePath;


		public TestClassPathResource(String path) {
			super(path);
		}


		public String getSavedRelativePath() {
			return this.relativePath;
		}

		@Override
		public Resource createRelative(String relativePath) {
			this.relativePath = relativePath;
			return this;
		}
	}

}
