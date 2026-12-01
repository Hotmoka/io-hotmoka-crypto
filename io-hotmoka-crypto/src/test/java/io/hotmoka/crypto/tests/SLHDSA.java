/*
Copyright 2026 Fausto Spoto

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package io.hotmoka.crypto.tests;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import io.hotmoka.crypto.SignatureAlgorithms;
import io.hotmoka.crypto.api.Signer;
import io.hotmoka.crypto.api.Verifier;
import io.hotmoka.testing.AbstractLoggedTests;

public class SLHDSA extends AbstractLoggedTests {

	private static final String DATA = "HELLO SLH-DSA-SHA2-128f";

	@Test
	@DisplayName("signs and verifies data with SLH-DSA-SHA2-128f")
	void signAndVerify() throws NoSuchAlgorithmException, InvalidKeyException, SignatureException {
		var slhdsa = SignatureAlgorithms.slhdsa();
		var keyPair = slhdsa.getKeyPair();
		Signer<String> signer = slhdsa.getSigner(keyPair.getPrivate(), String::getBytes);
		Verifier<String> verifier = slhdsa.getVerifier(keyPair.getPublic(), String::getBytes);
		byte[] signature = signer.sign(DATA);

		assertEquals(slhdsa.length().getAsInt(), signature.length);
		assertTrue(verifier.verify(DATA, signature), "data is not verified correctly");
		assertFalse(verifier.verify(DATA + "corrupted", signature), "corrupted data is verified");
	}

	@Test
	@DisplayName("encodes and decodes SLH-DSA keys")
	void keyEncodingRoundTrip() throws NoSuchAlgorithmException, InvalidKeySpecException, InvalidKeyException, SignatureException {
		var slhdsa = SignatureAlgorithms.slhdsa();
		var keyPair = slhdsa.getKeyPair();
		var publicKey = slhdsa.publicKeyFromEncoding(slhdsa.encodingOf(keyPair.getPublic()));
		var privateKey = slhdsa.privateKeyFromEncoding(slhdsa.encodingOf(keyPair.getPrivate()));
		Signer<String> signer = slhdsa.getSigner(privateKey, String::getBytes);
		Verifier<String> verifier = slhdsa.getVerifier(publicKey, String::getBytes);
		var signature = signer.sign(DATA);

		assertEquals(keyPair.getPublic(), publicKey);
		assertEquals(keyPair.getPrivate(), privateKey);
		assertTrue(verifier.verify(DATA, signature), "data is not verified correctly with decoded keys");
	}

	@Test
	@DisplayName("looks up SLH-DSA by name")
	void lookupByName() throws NoSuchAlgorithmException {
		assertEquals(SignatureAlgorithms.slhdsa(), SignatureAlgorithms.of("SLHDSA"));
	}

	@Test
	@DisplayName("derives SLH-DSA keys deterministically from entropy and a password")
	void deterministicKeyGeneration() throws NoSuchAlgorithmException, InvalidKeyException {
		var slhdsa = SignatureAlgorithms.slhdsa();
		var entropy = new byte[16];
		var first = slhdsa.getKeyPair(entropy, "password");
		var second = slhdsa.getKeyPair(entropy, "password");

		assertArrayEquals(slhdsa.encodingOf(first.getPublic()), slhdsa.encodingOf(second.getPublic()));
		assertArrayEquals(slhdsa.encodingOf(first.getPrivate()), slhdsa.encodingOf(second.getPrivate()));
	}
}