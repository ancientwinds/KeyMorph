package org.keymorph.app

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.KeyGenerator

/**
 * Share A lives in StrongBox when the device has it, and otherwise in the
 * hardware-backed Android Keystore. It is not uploaded and it is not a
 * synced passkey. The message pad is not derived from this key.
 */
object DeviceBoundStore {
    private const val ALIAS = "keymorph-share-a"

    fun ensureShareA() {
        val store = KeyStore.getInstance("AndroidKeyStore")
        store.load(null)
        if (store.containsAlias(ALIAS)) {
            return
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val builder = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
        try {
            builder.setIsStrongBoxBacked(true)
            generator.init(builder.build())
            generator.generateKey()
        } catch (_: Exception) {
            builder.setIsStrongBoxBacked(false)
            generator.init(builder.build())
            generator.generateKey()
        }
    }

    private val mailboxId = ByteArray(16)
    private var holder = false
    private var destroyed = false

    fun bind(id: ByteArray, isHolder: Boolean) {
        require(id.size == 16)
        id.copyInto(mailboxId)
        holder = isHolder
        destroyed = false
    }

    /** True only when this phone may send one 0x04. Callers do not wait. */
    fun queueDestroy(): Boolean {
        return holder && !destroyed && mailboxId.any { it != 0.toByte() }
    }

    /**
     * Delete is addressed with a copy taken while [mailboxId] is still the
     * real id. The id is zeroed only after [delete] returns.
     */
    fun deleteMailboxThenWipe(delete: (ByteArray) -> Unit) {
        val id = mailboxId.copyOf()
        delete(id)
        mailboxId.fill(0)
        holder = false
        destroyed = true
        id.fill(0)
    }
}
