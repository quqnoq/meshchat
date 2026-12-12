package com.example.meshchat

import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import java.security.SecureRandom

// Post-quantum signatures (ML-DSA-65, FIPS 204), used in addition to ECDSA.
object PqSign {
    const val PUB_LEN = 1952
    const val SIG_LEN = 3309

    // Returns (private key, public key) in their encoded forms.
    fun newKeys(): Pair<ByteArray, ByteArray> {
        val generator = MLDSAKeyPairGenerator()
        generator.init(MLDSAKeyGenerationParameters(SecureRandom(), MLDSAParameters.ml_dsa_65))
        val pair = generator.generateKeyPair()
        return Pair(
            (pair.private as MLDSAPrivateKeyParameters).encoded,
            (pair.public as MLDSAPublicKeyParameters).encoded
        )
    }

    fun sign(privateKey: ByteArray, data: ByteArray): ByteArray {
        val signer = MLDSASigner()
        signer.init(true, MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, privateKey))
        signer.update(data, 0, data.size)
        return signer.generateSignature()
    }

    fun verify(publicKey: ByteArray, data: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != PUB_LEN || signature.size != SIG_LEN) return false
        return try {
            val verifier = MLDSASigner()
            verifier.init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey))
            verifier.update(data, 0, data.size)
            verifier.verifySignature(signature)
        } catch (_: Exception) {
            false
        }
    }

    // Once a sender's ML-DSA key is known, ECDSA alone is no longer enough.
    fun accepts(pinnedKey: ByteArray?, data: ByteArray, signature: ByteArray): Boolean =
        pinnedKey == null || verify(pinnedKey, data, signature)
}
