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

package io.hotmoka.crypto.internal;

import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.OptionalInt;

import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * The ML-DSA-44 post-quantum signature algorithm standardized by FIPS 204.
 */
public class MLDSA44 extends AbstractSignatureAlgorithmImpl {

	private static final String ALGORITHM = "ML-DSA-44";

	/**
	 * The length of an X.509-encoded ML-DSA-44 public key.
	 */
	private static final OptionalInt PUBLIC_KEY_LENGTH = OptionalInt.of(1334);

	/**
	 * The length of a PKCS#8-encoded ML-DSA-44 private key.
	 */
	private static final OptionalInt PRIVATE_KEY_LENGTH = OptionalInt.of(2626);

	/**
	 * The length of an ML-DSA-44 signature.
	 */
	private static final OptionalInt SIGNATURE_LENGTH = OptionalInt.of(2420);

	private final Signature signature;
	private final KeyPairGenerator keyPairGenerator;
	private final KeyFactory keyFactory;

	public MLDSA44() throws NoSuchAlgorithmException {
		try {
			ensureProvider();
			this.signature = Signature.getInstance(ALGORITHM, BouncyCastleProvider.PROVIDER_NAME);
			this.keyPairGenerator = newKeyPairGenerator(CryptoServicesRegistrar.getSecureRandom());
			this.keyFactory = KeyFactory.getInstance(ALGORITHM, BouncyCastleProvider.PROVIDER_NAME);
		}
		catch (NoSuchProviderException e) {
			throw new NoSuchAlgorithmException(e);
		}
	}

	private KeyPairGenerator newKeyPairGenerator(SecureRandom random) throws NoSuchAlgorithmException, NoSuchProviderException {
		var keyPairGenerator = KeyPairGenerator.getInstance(ALGORITHM, BouncyCastleProvider.PROVIDER_NAME);

		try {
			keyPairGenerator.initialize(MLDSAParameterSpec.ml_dsa_44, random);
			return keyPairGenerator;
		}
		catch (InvalidAlgorithmParameterException e) {
			throw new IllegalStateException("Unexpected exception", e);
		}
	}

	@Override
	protected KeyPairGenerator mkKeyPairGenerator(SecureRandom random) {
		try {
			return newKeyPairGenerator(random);
		}
		catch (NoSuchAlgorithmException | NoSuchProviderException e) {
			// impossible, since this object has already been constructed successfully
			throw new IllegalStateException("Unexpected exception", e);
		}
	}

	@Override
	public KeyPair getKeyPair() {
		return keyPairGenerator.generateKeyPair();
	}

	@Override
	protected byte[] sign(byte[] bytes, PrivateKey privateKey) throws InvalidKeyException, SignatureException {
		synchronized (signature) {
			signature.initSign(privateKey);
			signature.update(bytes);
			return signature.sign();
		}
	}

	@Override
	protected boolean verify(byte[] bytes, PublicKey publicKey, byte[] signature) throws InvalidKeyException, SignatureException {
		synchronized (this.signature) {
			this.signature.initVerify(publicKey);
			this.signature.update(bytes);
			return this.signature.verify(signature);
		}
	}

	@Override
	public PublicKey publicKeyFromEncoding(byte[] encoded) throws InvalidKeySpecException {
		return keyFactory.generatePublic(new X509EncodedKeySpec(encoded));
	}

	@Override
	public PrivateKey privateKeyFromEncoding(byte[] encoded) throws InvalidKeySpecException {
		return keyFactory.generatePrivate(new PKCS8EncodedKeySpec(encoded));
	}

	@Override
	public String getName() {
		return "mldsa44";
	}

	@Override
	public OptionalInt publicKeyLength() {
		return PUBLIC_KEY_LENGTH;
	}

	@Override
	public OptionalInt privateKeyLength() {
		return PRIVATE_KEY_LENGTH;
	}

	@Override
	public OptionalInt length() {
		return SIGNATURE_LENGTH;
	}

	private static void ensureProvider() {
		if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null)
			Security.addProvider(new BouncyCastleProvider());
	}
}