/*
Copyright 2021 Fausto Spoto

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

import java.util.function.Function;

import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;

import io.hotmoka.crypto.HashingAlgorithms;
import io.hotmoka.testing.AbstractLoggedTests;

public class SHA3_512 extends AbstractLoggedTests {

	@Test
	public void hashesAbc() throws Exception {
		var hasher = HashingAlgorithms.sha3_512().getHasher(Function.identity());
		byte[] digest = hasher.hash("abc".getBytes());

		assertEquals(64, digest.length);
		assertEquals(
			"b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
			Hex.toHexString(digest));
	}

	@Test
	public void lookupByNameWorks() throws Exception {
		var direct = HashingAlgorithms.sha3_512().getHasher(Function.identity()).hash("abc".getBytes());
		var byName = HashingAlgorithms.of("sha3_512").getHasher(Function.identity()).hash("abc".getBytes());

		assertArrayEquals(direct, byName);
	}
}
