package com.example.meshchat

import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

// Long-term identity keys derived from a BIP-39 seed. The same phrase always
// gives the same keys. Daily epoch keys stay random and are not derived here.
class SeedKeys(
    val ecPriv: ByteArray, val ecPub: ByteArray,
    val kemPriv: ByteArray, val kemPub: ByteArray,
    val kem1024Priv: ByteArray, val kem1024Pub: ByteArray,
    val pqPriv: ByteArray, val pqPub: ByteArray
)

object SeedIdentity {
    // Changing a label or the derivation changes everybody's identity.
    private fun expand(seed: ByteArray, label: String, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA512")
        mac.init(SecretKeySpec("meshchat-identity-v1".toByteArray(), "HmacSHA512"))
        val prk = mac.doFinal(seed)
        mac.init(SecretKeySpec(prk, "HmacSHA512"))
        mac.update(label.toByteArray())
        return mac.doFinal(byteArrayOf(1)).copyOf(length)
    }

    // Hands the generators exactly the derived bytes, in order.
    private class Fixed(private val data: ByteArray) : SecureRandom() {
        private var at = 0
        override fun nextBytes(bytes: ByteArray) {
            check(at + bytes.size <= data.size) { "Key generator asked for too many bytes" }
            data.copyInto(bytes, 0, at, at + bytes.size)
            at += bytes.size
        }
    }

    fun derive(seed: ByteArray): SeedKeys {
        val curve = CustomNamedCurves.getByName("secp256r1")
        val d = BigInteger(1, expand(seed, "ec-p256", 48))
            .mod(curve.n.subtract(BigInteger.ONE)).add(BigInteger.ONE)
        val q = curve.g.multiply(d).normalize()
        val spec = AlgorithmParameters.getInstance("EC").run {
            init(ECGenParameterSpec("secp256r1"))
            getParameterSpec(ECParameterSpec::class.java)
        }
        val factory = KeyFactory.getInstance("EC")
        val ecPriv = factory.generatePrivate(ECPrivateKeySpec(d, spec)).encoded
        val point = ECPoint(q.affineXCoord.toBigInteger(), q.affineYCoord.toBigInteger())
        val ecPub = factory.generatePublic(ECPublicKeySpec(point, spec)).encoded

        fun kem(parameters: MLKEMParameters, label: String): Pair<ByteArray, ByteArray> {
            val gen = MLKEMKeyPairGenerator()
            gen.init(MLKEMKeyGenerationParameters(Fixed(expand(seed, label, 64)), parameters))
            val kp = gen.generateKeyPair()
            return Pair(
                (kp.private as MLKEMPrivateKeyParameters).encoded,
                (kp.public as MLKEMPublicKeyParameters).encoded
            )
        }
        val kem768 = kem(MLKEMParameters.ml_kem_768, "ml-kem-768")
        val kem1024 = kem(MLKEMParameters.ml_kem_1024, "ml-kem-1024")

        val dsa = MLDSAKeyPairGenerator()
        dsa.init(MLDSAKeyGenerationParameters(Fixed(expand(seed, "ml-dsa-65", 32)), MLDSAParameters.ml_dsa_65))
        val pq = dsa.generateKeyPair()

        return SeedKeys(
            ecPriv, ecPub, kem768.first, kem768.second, kem1024.first, kem1024.second,
            (pq.private as MLDSAPrivateKeyParameters).encoded,
            (pq.public as MLDSAPublicKeyParameters).encoded
        )
    }
}
