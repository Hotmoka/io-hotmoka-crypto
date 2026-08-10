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

package io.hotmoka.crypto.internal;

import java.io.IOException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.SignatureException;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.util.OptionalInt;
import java.util.Arrays;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.bouncycastle.pqc.crypto.util.PrivateKeyFactory;
import org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.pqc.crypto.util.PublicKeyFactory;
import org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.pqc.legacy.crypto.qtesla.QTESLAKeyGenerationParameters;
import org.bouncycastle.pqc.legacy.crypto.qtesla.QTESLAKeyPairGenerator;
import org.bouncycastle.pqc.legacy.crypto.qtesla.QTESLAPrivateKeyParameters;
import org.bouncycastle.pqc.legacy.crypto.qtesla.QTESLAPublicKeyParameters;
import org.bouncycastle.pqc.legacy.crypto.qtesla.QTESLASecurityCategory;
import org.bouncycastle.pqc.legacy.crypto.qtesla.QTESLASigner;

/**
 * A signature algorithm that signs data with the qTESLA-p-III signature scheme.
 */
public class QTESLA3 extends AbstractSignatureAlgorithmImpl {

    /**
     * The key pair generator.
     */
    private final KeyPairGenerator keyPairGenerator;

    /**
     * The actual signing algorithm.
     */
    private final QTESLASigner signer;

    public QTESLA3() throws NoSuchAlgorithmException {
		this.keyPairGenerator = mkKeyPairGenerator(CryptoServicesRegistrar.getSecureRandom());
		this.signer = new QTESLASigner();
	}

    @Override
	protected KeyPairGenerator mkKeyPairGenerator(SecureRandom random) {
		return new KeyPairGenerator("QTESLA") {
			private SecureRandom currentRandom = random;

			@Override
			public KeyPair generateKeyPair() {
				var generator = new QTESLAKeyPairGenerator();
				generator.init(new QTESLAKeyGenerationParameters(QTESLASecurityCategory.PROVABLY_SECURE_III, currentRandom));
				AsymmetricCipherKeyPair pair = generator.generateKeyPair();
				return new KeyPair(
					new QTeslaPublicKey((QTESLAPublicKeyParameters) pair.getPublic()),
					new QTeslaPrivateKey((QTESLAPrivateKeyParameters) pair.getPrivate()));
			}

			@Override
			public void initialize(int keysize, SecureRandom random) {
				this.currentRandom = random;
			}

			@Override
			public void initialize(AlgorithmParameterSpec params, SecureRandom random) throws InvalidAlgorithmParameterException {
				if (params != null)
					throw new InvalidAlgorithmParameterException("qTESLA does not accept custom JCA parameters here");

				this.currentRandom = random;
			}
		};
	}

	@Override
    public KeyPair getKeyPair() {
    	return keyPairGenerator.generateKeyPair();
    }

    @Override
    protected byte[] sign(byte[] bytes, PrivateKey privateKey) throws SignatureException, InvalidKeyException {
        synchronized (signer) {
            try {
                signer.init(true, ((QTeslaPrivateKey) privateKey).parameters);
                return signer.generateSignature(bytes);
            }
            catch (ClassCastException e) {
            	throw new InvalidKeyException("not a qTESLA private key", e);
            }
            catch (Exception e) {
                throw new SignatureException("cannot generate signature", e);
            }
        }
    }

    @Override
    protected boolean verify(byte[] bytes, PublicKey publicKey, byte[] signature) throws InvalidKeyException, SignatureException {
        synchronized (signer) {
            try {
                signer.init(false, ((QTeslaPublicKey) publicKey).parameters);
                return signer.verifySignature(bytes, signature);
            }
            catch (ClassCastException e) {
            	throw new InvalidKeyException("not a qTESLA public key", e);
            }
            catch (Exception e){
                throw new SignatureException("cannot verify signature", e);
            }
        }
    }

    @Override
    public PublicKey publicKeyFromEncoding(byte[] encoded) throws InvalidKeySpecException {
    	try {
    		return new QTeslaPublicKey((QTESLAPublicKeyParameters) PublicKeyFactory.createKey(encoded));
    	}
    	catch (IOException | ClassCastException e) {
    		throw new InvalidKeySpecException(e);
    	}
    }

    @Override
	public PrivateKey privateKeyFromEncoding(byte[] encoded) throws InvalidKeySpecException {
		try {
			return new QTeslaPrivateKey((QTESLAPrivateKeyParameters) PrivateKeyFactory.createKey(encoded));
		}
		catch (IOException | ClassCastException e) {
			throw new InvalidKeySpecException(e);
		}
	}

    @Override
	public String getName() {
		return "qtesla3"; // optimization
	}

    @Override
	public OptionalInt publicKeyLength() {
		return OptionalInt.of(38456);
	}

	@Override
	public OptionalInt privateKeyLength() {
		return OptionalInt.of(12422);
	}

	@Override
	public OptionalInt length() {
		return OptionalInt.of(5664);
	}

	private static final class QTeslaPublicKey implements PublicKey {
		private static final long serialVersionUID = 1L;
		private final QTESLAPublicKeyParameters parameters;

		private QTeslaPublicKey(QTESLAPublicKeyParameters parameters) {
			this.parameters = parameters;
		}

		@Override
		public String getAlgorithm() {
			return "QTESLA";
		}

		@Override
		public String getFormat() {
			return "X.509";
		}

		@Override
		public byte[] getEncoded() {
			try {
				return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(parameters).getEncoded();
			}
			catch (IOException e) {
				throw new IllegalStateException("cannot encode qTESLA public key", e);
			}
		}

		@Override
		public boolean equals(Object other) {
			return other instanceof QTeslaPublicKey qpk && Arrays.equals(getEncoded(), qpk.getEncoded());
		}

		@Override
		public int hashCode() {
			return Arrays.hashCode(getEncoded());
		}
	}

	private static final class QTeslaPrivateKey implements PrivateKey {
		private static final long serialVersionUID = 1L;
		private final QTESLAPrivateKeyParameters parameters;

		private QTeslaPrivateKey(QTESLAPrivateKeyParameters parameters) {
			this.parameters = parameters;
		}

		@Override
		public String getAlgorithm() {
			return "QTESLA";
		}

		@Override
		public String getFormat() {
			return "PKCS#8";
		}

		@Override
		public byte[] getEncoded() {
			try {
				return PrivateKeyInfoFactory.createPrivateKeyInfo(parameters).getEncoded();
			}
			catch (IOException e) {
				throw new IllegalStateException("cannot encode qTESLA private key", e);
			}
		}

		@Override
		public boolean equals(Object other) {
			return other instanceof QTeslaPrivateKey qsk && Arrays.equals(getEncoded(), qsk.getEncoded());
		}

		@Override
		public int hashCode() {
			return Arrays.hashCode(getEncoded());
		}
	}
}
