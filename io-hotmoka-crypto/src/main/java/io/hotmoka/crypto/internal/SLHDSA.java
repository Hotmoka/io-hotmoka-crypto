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
import org.bouncycastle.jcajce.spec.SLHDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * An SLH-DSA post-quantum signature algorithm standardized by FIPS 205.
 */
public class SLHDSA extends AbstractSignatureAlgorithmImpl {

	private static final String ALGORITHM = "SLH-DSA";

	/**
	 * The name of the algorithm, including the specific parameters.
	 */
	private final String name;

	/**
	 * The specific parameters used for the algorithm.
	 */
	private final SLHDSAParameterSpec parameters;

	/**
	 * The length of a signature with this algorithm, if any.
	 */
	private final OptionalInt signatureLength;

	/**
	 * The length of a private key for this algorithm, if any.
	 */
	private final OptionalInt privateKeyLength;

	/**
	 * The length of a public key for this algorithm, if any.
	 */
	private final OptionalInt publicKeyLength;

	private final Signature signature;
	private final KeyPairGenerator keyPairGenerator;
	private final KeyFactory keyFactory;

	/**
	 * Creates a new SLHDSA signature algorithm with the given parameters.
	 *
	 * @param name the name of the algorithm
	 * @param parameters the parameters of the algorithm
	 * @param privateKeyLength the length of a private key for the algorithm, if any
	 * @param publicKeyLength the length of a public key for the algorithm, if any
	 * @param signatureLength the length of a signature with the algorithm, if any
	 * @throws NoSuchAlgorithmException if the SLHDSA implementation is not available
	 */
	public SLHDSA(String name, SLHDSAParameterSpec parameters, OptionalInt privateKeyLength, OptionalInt publicKeyLength, OptionalInt signatureLength) throws NoSuchAlgorithmException {
		this.name = name;
		this.parameters = parameters;
		this.privateKeyLength = privateKeyLength;
		this.publicKeyLength = publicKeyLength;
		this.signatureLength = signatureLength;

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
			keyPairGenerator.initialize(parameters, random);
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
		return name;
	}

	@Override
	public OptionalInt publicKeyLength() {
		return publicKeyLength;
	}

	@Override
	public OptionalInt privateKeyLength() {
		return privateKeyLength;
	}

	@Override
	public OptionalInt length() {
		return signatureLength;
	}

	private static void ensureProvider() {
		if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null)
			Security.addProvider(new BouncyCastleProvider());
	}
}