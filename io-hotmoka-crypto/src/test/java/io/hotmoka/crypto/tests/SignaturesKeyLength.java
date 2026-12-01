/*
Copyright 2024 Fausto Spoto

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

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import io.hotmoka.crypto.SignatureAlgorithms;
import io.hotmoka.testing.AbstractLoggedTests;

public class SignaturesKeyLength extends AbstractLoggedTests {

    @Test
    @DisplayName("verifies the length of the keys of the ED25519 signature algorithm")
    void testED25519KeysLength() throws NoSuchAlgorithmException, InvalidKeyException {
    	// create the signature algorithm
    	var ed25519 = SignatureAlgorithms.ed25519();
    	// create a key pair (public, private) with that signature algorithm
    	var keyPair = ed25519.getKeyPair();

    	// checks that the keys have the expected length
    	assertEquals(ed25519.publicKeyLength().getAsInt(), ed25519.encodingOf(keyPair.getPublic()).length);
    	assertEquals(ed25519.privateKeyLength().getAsInt(), ed25519.encodingOf(keyPair.getPrivate()).length);
    }

	@Test
	@DisplayName("verifies the length of the keys of the ML-DSA-44 signature algorithm")
	void testMLDSA44KeysLength() throws NoSuchAlgorithmException, InvalidKeyException {
		var mldsa44 = SignatureAlgorithms.mldsa44();
		var keyPair = mldsa44.getKeyPair();

		assertEquals(mldsa44.publicKeyLength().getAsInt(), mldsa44.encodingOf(keyPair.getPublic()).length);
		assertEquals(mldsa44.privateKeyLength().getAsInt(), mldsa44.encodingOf(keyPair.getPrivate()).length);
	}

	@Test
	@DisplayName("verifies the length of the keys of the SLH-DSA signature algorithm")
	void testSLHDSAKeysLength() throws NoSuchAlgorithmException, InvalidKeyException {
		var slhdsa = SignatureAlgorithms.slhdsa();
		var keyPair = slhdsa.getKeyPair();

		assertEquals(slhdsa.publicKeyLength().getAsInt(), slhdsa.encodingOf(keyPair.getPublic()).length);
		assertEquals(slhdsa.privateKeyLength().getAsInt(), slhdsa.encodingOf(keyPair.getPrivate()).length);
	}
}