package app.enclave

import app.enclave.crypto.Kdf
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test
import java.security.MessageDigest

/** Several keyfiles, and vaults made with one still opening after the update. */
class KeyfilesTest {
    private fun hash(bytes: ByteArray) = Kdf.keyfileSecret(bytes.inputStream())

    @Test
    fun oneKeyfileIsExactlyAsBefore() {
        val file = ByteArray(100_000) { (it * 7).toByte() }
        // What 0.6 and earlier fed Argon2: the SHA-512 of the whole file.
        val before = MessageDigest.getInstance("SHA-512").digest(file)
        assertArrayEquals(before, Kdf.keyfilesSecret(listOf(hash(file))))
    }

    @Test
    fun severalInAnyOrderAllNeeded() {
        val a = hash("first".toByteArray())
        val b = hash("second".toByteArray())
        val c = hash("third".toByteArray())
        assertNull(Kdf.keyfilesSecret(emptyList()))
        val abc = Kdf.keyfilesSecret(listOf(a, b, c))!!
        assertArrayEquals(abc, Kdf.keyfilesSecret(listOf(c, a, b)))
        assertFalse(abc.contentEquals(Kdf.keyfilesSecret(listOf(a, b))))
        assertFalse(abc.contentEquals(a))
        // The hashes passed in are left as they were (the caller zeroes its own).
        assertArrayEquals(hash("first".toByteArray()), a)
    }
}
