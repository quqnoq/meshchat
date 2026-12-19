package com.example.meshchat

import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters
import java.io.ByteArrayOutputStream
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.spec.PKCS8EncodedKeySpec

// Forward secrecy: key pairs (EC P-256, ML-KEM-768 and ML-KEM-1024) that live about a day.
//
// A sender who knows a contact's current epoch keys encrypts to them instead of to the
// contact's long-term keys. The contact deletes the private halves KEEP_MS after the key
// pair was made, so a phone whose long-term keys (or storage) are taken later cannot
// open traffic that was recorded earlier. The same hybrid derivation as before is used,
// so the result is only as weak as the stronger of ECDH and ML-KEM.
class EpochKeys(
    val createdMs: Long,
    val ecPriv: PrivateKey,
    val ecPubDer: ByteArray,
    val kemPriv: MLKEMPrivateKeyParameters,
    val kemPub: ByteArray,
    val kem1024Priv: MLKEMPrivateKeyParameters,
    val kem1024Pub: ByteArray
) {
    // Private halves as raw bytes, for storage. The caller wraps them before saving.
    fun rawEc(): ByteArray = ecPriv.encoded
    fun rawKem(): ByteArray = kemPriv.encoded
    fun rawKem1024(): ByteArray = kem1024Priv.encoded

    companion object {
        const val DAY_MS = 24L * 60 * 60 * 1000

        // A sender uses an epoch key pair only while it is younger than this. A message
        // may then take up to MAX_AGE (12 hours) to arrive, so the private halves are
        // kept until USE_MAX_MS + 12 h, plus one hour of margin.
        const val USE_MAX_MS = 30L * 60 * 60 * 1000
        const val KEEP_MS = 43L * 60 * 60 * 1000

        fun create(nowMs: Long): EpochKeys {
            val ec = MeshCrypto.newKeys()
            val (kemPriv, kemPub) = MeshCrypto.newKemKeys()
            val (kem1024Priv, kem1024Pub) = MeshCrypto.newKemKeys(MLKEMParameters.ml_kem_1024)
            return EpochKeys(
                nowMs, ec.private, ec.public.encoded,
                kemPriv, kemPub.encoded, kem1024Priv, kem1024Pub.encoded
            )
        }

        fun restore(
            createdMs: Long, ecPrivPkcs8: ByteArray, ecPubDer: ByteArray,
            kemPriv: ByteArray, kemPub: ByteArray, kem1024Priv: ByteArray, kem1024Pub: ByteArray
        ): EpochKeys = EpochKeys(
            createdMs,
            KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(ecPrivPkcs8)),
            ecPubDer,
            MeshCrypto.kemPrivFromBytes(kemPriv), kemPub,
            MeshCrypto.kem1024PrivFromBytes(kem1024Priv), kem1024Pub
        )

        fun expired(createdMs: Long, nowMs: Long): Boolean = nowMs - createdMs >= KEEP_MS

        fun usable(createdMs: Long, nowMs: Long): Boolean =
            createdMs <= nowMs + 10L * 60 * 1000 && nowMs - createdMs < USE_MAX_MS

        // What the owner signs (with ECDSA and ML-DSA-65) to announce epoch keys.
        fun announceInput(
            identityDer: ByteArray, createdMs: Long, ecPubDer: ByteArray,
            kemPub: ByteArray, kem1024Pub: ByteArray
        ): ByteArray {
            val out = ByteArrayOutputStream()
            fun block(b: ByteArray) {
                out.write((b.size shr 8) and 0xFF)
                out.write(b.size and 0xFF)
                out.write(b)
            }
            block("meshchat-epoch-v1".toByteArray(Charsets.UTF_8))
            block(identityDer)
            block(MeshCrypto.longToBytesPublic(createdMs))
            block(ecPubDer)
            block(kemPub)
            block(kem1024Pub)
            return out.toByteArray()
        }
    }
}
