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

public class MLDSA44 extends AbstractLoggedTests {

	private static final String DATA = "HELLO ML-DSA-44";

	@Test
	@DisplayName("signs and verifies data with ML-DSA-44")
	void signAndVerify() throws NoSuchAlgorithmException, InvalidKeyException, SignatureException {
		var mldsa44 = SignatureAlgorithms.mldsa44();
		var keyPair = mldsa44.getKeyPair();
		Signer<String> signer = mldsa44.getSigner(keyPair.getPrivate(), String::getBytes);
		Verifier<String> verifier = mldsa44.getVerifier(keyPair.getPublic(), String::getBytes);
		byte[] signature = signer.sign(DATA);

		assertEquals(mldsa44.length().getAsInt(), signature.length);
		assertTrue(verifier.verify(DATA, signature), "data is not verified correctly");
		assertFalse(verifier.verify(DATA + "corrupted", signature), "corrupted data is verified");
	}

	@Test
	@DisplayName("encodes and decodes ML-DSA-44 keys")
	void keyEncodingRoundTrip() throws NoSuchAlgorithmException, InvalidKeyException, InvalidKeySpecException, SignatureException {
		var mldsa44 = SignatureAlgorithms.mldsa44();
		var keyPair = mldsa44.getKeyPair();
		var publicKey = mldsa44.publicKeyFromEncoding(mldsa44.encodingOf(keyPair.getPublic()));
		var privateKey = mldsa44.privateKeyFromEncoding(mldsa44.encodingOf(keyPair.getPrivate()));
		Signer<String> signer = mldsa44.getSigner(privateKey, String::getBytes);
		Verifier<String> verifier = mldsa44.getVerifier(publicKey, String::getBytes);
		var signature = signer.sign(DATA);

		assertEquals(keyPair.getPublic(), publicKey);
		assertEquals(keyPair.getPrivate(), privateKey);
		assertTrue(verifier.verify(DATA, signature), "data is not verified correctly with decoded keys");
	}

	@Test
	@DisplayName("looks up ML-DSA-44 by name")
	void lookupByName() throws NoSuchAlgorithmException {
		assertEquals(SignatureAlgorithms.mldsa44(), SignatureAlgorithms.of("MLDSA44"));
	}

	@Test
	@DisplayName("derives ML-DSA-44 keys deterministically from entropy and a password")
	void deterministicKeyGeneration() throws NoSuchAlgorithmException, InvalidKeyException {
		var mldsa44 = SignatureAlgorithms.mldsa44();
		var entropy = new byte[16];
		var first = mldsa44.getKeyPair(entropy, "password");
		var second = mldsa44.getKeyPair(entropy, "password");

		assertArrayEquals(mldsa44.encodingOf(first.getPublic()), mldsa44.encodingOf(second.getPublic()));
		assertArrayEquals(mldsa44.encodingOf(first.getPrivate()), mldsa44.encodingOf(second.getPrivate()));
	}
}
