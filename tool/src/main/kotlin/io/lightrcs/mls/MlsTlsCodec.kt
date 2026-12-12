package io.lightrcs.mls

/**
 * Exception thrown when RFC 9420 TLS presentation-language encoding or decoding fails
 * (e.g., truncated input, non-canonical VarInt, reserved prefix, oversized vector, or trailing bytes).
 */
class MlsCodecException(
    message: String,
    cause: Throwable? = null,
) : IllegalArgumentException(message, cause)

/**
 * Constants and top-level helpers for RFC 9420 §2.1.2 TLS presentation-language serialization.
 */
object MlsTlsCodec {
    /** Maximum representable value in RFC 9420 30-bit variable-length integer encoding (2^30 - 1). */
    const val MAX_VARINT_VALUE: Int = (1 shl 30) - 1

    /** Default per-vector byte cap (4 MiB) to defend against OOM on hostile length prefixes. */
    const val DEFAULT_MAX_VECTOR_BYTES: Int = 4 * 1024 * 1024

    /** Encodes a value using a freshly allocated [MlsTlsWriter]. */
    inline fun encode(
        initialCapacity: Int = 128,
        block: MlsTlsWriter.() -> Unit,
    ): ByteArray {
        val writer = MlsTlsWriter(initialCapacity)
        writer.block()
        return writer.toByteArray()
    }

    /** Decodes [bytes] and asserts that every single byte was consumed (zero trailing garbage). */
    inline fun <T> decodeExact(
        bytes: ByteArray,
        maxVectorBytes: Int = DEFAULT_MAX_VECTOR_BYTES,
        block: MlsTlsReader.() -> T,
    ): T {
        val reader = MlsTlsReader(bytes, maxVectorBytes = maxVectorBytes)
        val value = reader.block()
        reader.requireEnd()
        return value
    }

    /** Encodes a single RFC 9420 §2.1.2 VarInt length header. */
    fun encodeVarInt(value: Int): ByteArray = encode(4) { writeVarInt(value) }

    /** Decodes a single RFC 9420 §2.1.2 VarInt length header, requiring exact consumption. */
    fun decodeVarInt(bytes: ByteArray): Int = decodeExact(bytes) { readVarInt() }
}

/**
 * Big-endian writer implementing RFC 9420 §2.1.2 TLS presentation-language primitives
 * and minimal-width 1/2/4-byte VarInt length headers.
 */
class MlsTlsWriter(initialCapacity: Int = 128) {
    private var buffer = ByteArray(initialCapacity.coerceAtLeast(16))
    private var size: Int = 0

    val byteSize: Int
        get() = size

    fun writeUint8(value: Int) {
        if (value !in 0..0xFF) {
            throw MlsCodecException("uint8 out of range: $value")
        }
        ensureCapacity(1)
        buffer[size++] = value.toByte()
    }

    fun writeUint16(value: Int) {
        if (value !in 0..0xFFFF) {
            throw MlsCodecException("uint16 out of range: $value")
        }
        ensureCapacity(2)
        buffer[size++] = ((value ushr 8) and 0xFF).toByte()
        buffer[size++] = (value and 0xFF).toByte()
    }

    fun writeUint32(value: Long) {
        if (value < 0L || value > 0xFFFF_FFFFL) {
            throw MlsCodecException("uint32 out of range: $value")
        }
        ensureCapacity(4)
        buffer[size++] = ((value ushr 24) and 0xFFL).toByte()
        buffer[size++] = ((value ushr 16) and 0xFFL).toByte()
        buffer[size++] = ((value ushr 8) and 0xFFL).toByte()
        buffer[size++] = (value and 0xFFL).toByte()
    }

    fun writeUint32(value: Int) {
        if (value < 0) {
            throw MlsCodecException("uint32 out of range: $value")
        }
        writeUint32(value.toLong())
    }

    fun writeUint64(value: Long) {
        ensureCapacity(8)
        buffer[size++] = ((value ushr 56) and 0xFFL).toByte()
        buffer[size++] = ((value ushr 48) and 0xFFL).toByte()
        buffer[size++] = ((value ushr 40) and 0xFFL).toByte()
        buffer[size++] = ((value ushr 32) and 0xFFL).toByte()
        buffer[size++] = ((value ushr 24) and 0xFFL).toByte()
        buffer[size++] = ((value ushr 16) and 0xFFL).toByte()
        buffer[size++] = ((value ushr 8) and 0xFFL).toByte()
        buffer[size++] = (value and 0xFFL).toByte()
    }

    fun writeBytes(bytes: ByteArray) {
        if (bytes.isEmpty()) return
        ensureCapacity(bytes.size)
        bytes.copyInto(buffer, destinationOffset = size)
        size += bytes.size
    }

    /**
     * Writes an RFC 9420 §2.1.2 canonical minimum-width variable-length integer:
     * - 0..63 -> 1 byte (prefix 00)
     * - 64..16383 -> 2 bytes (prefix 01)
     * - 16384..1073741823 -> 4 bytes (prefix 10)
     */
    fun writeVarInt(value: Int) {
        if (value < 0 || value > MlsTlsCodec.MAX_VARINT_VALUE) {
            throw MlsCodecException("VarInt value out of range [0, ${MlsTlsCodec.MAX_VARINT_VALUE}]: $value")
        }
        when {
            value <= 0x3F -> {
                ensureCapacity(1)
                buffer[size++] = value.toByte()
            }
            value <= 0x3FFF -> {
                ensureCapacity(2)
                buffer[size++] = (0x40 or ((value ushr 8) and 0x3F)).toByte()
                buffer[size++] = (value and 0xFF).toByte()
            }
            else -> {
                ensureCapacity(4)
                buffer[size++] = (0x80 or ((value ushr 24) and 0x3F)).toByte()
                buffer[size++] = ((value ushr 16) and 0xFF).toByte()
                buffer[size++] = ((value ushr 8) and 0xFF).toByte()
                buffer[size++] = (value and 0xFF).toByte()
            }
        }
    }

    /** Writes an `opaque x<V>` variable-length byte vector. */
    fun writeOpaqueVar(bytes: ByteArray) {
        writeVarInt(bytes.size)
        writeBytes(bytes)
    }

    /** Encodes a structured variable-length vector `T x<V>` using a nested writer. */
    inline fun writeVector(block: MlsTlsWriter.() -> Unit) {
        val nested = MlsTlsWriter()
        nested.block()
        val encoded = nested.toByteArray()
        nested.clear()
        writeOpaqueVar(encoded)
    }

    /** Writes an RFC 9420 `optional<T>` presence flag (0 or 1) followed by [block] when present. */
    inline fun writeOptional(
        present: Boolean,
        block: MlsTlsWriter.() -> Unit = {},
    ) {
        if (present) {
            writeUint8(1)
            block()
        } else {
            writeUint8(0)
        }
    }

    fun toByteArray(): ByteArray = buffer.copyOf(size)

    /** Zeroizes the internal buffer to avoid retaining sensitive intermediate bytes. */
    fun clear() {
        buffer.fill(0)
        size = 0
    }

    private fun ensureCapacity(additional: Int) {
        if (additional < 0) {
            throw MlsCodecException("Negative write length: $additional")
        }
        val needed = size.toLong() + additional.toLong()
        if (needed > MlsTlsCodec.MAX_VARINT_VALUE.toLong()) {
            throw MlsCodecException("Buffer growth exceeds maximum MLS vector limit: $needed")
        }
        if (needed <= buffer.size.toLong()) return
        var nextCapacity = buffer.size.toLong()
        while (nextCapacity < needed) {
            nextCapacity = (nextCapacity * 2L).coerceAtLeast(needed)
        }
        val clamped = nextCapacity.coerceAtMost(MlsTlsCodec.MAX_VARINT_VALUE.toLong()).toInt()
        buffer = buffer.copyOf(clamped)
    }
}

/**
 * Bounds-checked big-endian reader for RFC 9420 §2.1.2 TLS presentation-language structures.
 * Validates lengths against BOTH [maxVectorBytes] and [remaining] prior to any allocation.
 */
class MlsTlsReader(
    private val data: ByteArray,
    private val startOffset: Int = 0,
    private val endOffset: Int = data.size,
    private val maxVectorBytes: Int = MlsTlsCodec.DEFAULT_MAX_VECTOR_BYTES,
) {
    private var pos: Int = startOffset

    init {
        if (startOffset < 0 || endOffset < startOffset || endOffset > data.size) {
            throw MlsCodecException(
                "Invalid reader slice [$startOffset, $endOffset) for array length ${data.size}"
            )
        }
        if (maxVectorBytes < 0) {
            throw MlsCodecException("maxVectorBytes must be non-negative: $maxVectorBytes")
        }
    }

    val remaining: Int
        get() = endOffset - pos

    val position: Int
        get() = pos - startOffset

    fun hasRemaining(): Boolean = pos < endOffset

    fun readUint8(): Int {
        requireAvailable(1)
        return data[pos++].toInt() and 0xFF
    }

    fun readUint16(): Int {
        requireAvailable(2)
        val b0 = data[pos++].toInt() and 0xFF
        val b1 = data[pos++].toInt() and 0xFF
        return (b0 shl 8) or b1
    }

    fun readUint32(): Long {
        requireAvailable(4)
        val b0 = (data[pos++].toLong() and 0xFFL) shl 24
        val b1 = (data[pos++].toLong() and 0xFFL) shl 16
        val b2 = (data[pos++].toLong() and 0xFFL) shl 8
        val b3 = data[pos++].toLong() and 0xFFL
        return b0 or b1 or b2 or b3
    }

    fun readUint32Int(): Int {
        val value = readUint32()
        if (value > Int.MAX_VALUE.toLong()) {
            throw MlsCodecException("uint32 exceeds signed Int range: $value")
        }
        return value.toInt()
    }

    fun readUint64(): Long {
        requireAvailable(8)
        var acc = 0L
        for (i in 0 until 8) {
            acc = (acc shl 8) or (data[pos++].toLong() and 0xFFL)
        }
        return acc
    }

    fun readFixedBytes(length: Int): ByteArray {
        if (length < 0) {
            throw MlsCodecException("Negative fixed length: $length")
        }
        if (length > maxVectorBytes) {
            throw MlsCodecException("Fixed byte read $length exceeds max limit $maxVectorBytes")
        }
        requireAvailable(length)
        val result = data.copyOfRange(pos, pos + length)
        pos += length
        return result
    }

    /**
     * Decodes an RFC 9420 §2.1.2 variable-length integer.
     * Strictly rejects prefix `11` and any non-minimal encoding per RFC 9420 §2.1.2.
     */
    fun readVarInt(): Int {
        val first = readUint8()
        val prefix = (first ushr 6) and 0x03
        return when (prefix) {
            0 -> first and 0x3F
            1 -> {
                val second = readUint8()
                val value = ((first and 0x3F) shl 8) or second
                if (value < 64) {
                    throw MlsCodecException("Non-canonical 2-byte VarInt encoding for value $value")
                }
                value
            }
            2 -> {
                requireAvailable(3)
                val b1 = data[pos++].toInt() and 0xFF
                val b2 = data[pos++].toInt() and 0xFF
                val b3 = data[pos++].toInt() and 0xFF
                val value = ((first and 0x3F) shl 24) or (b1 shl 16) or (b2 shl 8) or b3
                if (value < 16384) {
                    throw MlsCodecException("Non-canonical 4-byte VarInt encoding for value $value")
                }
                value
            }
            else -> throw MlsCodecException("Invalid VarInt prefix 0b11 in byte 0x${first.toString(16)}")
        }
    }

    /** Reads an `opaque x<V>` byte array after strict length and bounds checks. */
    fun readOpaqueVar(maxBytes: Int = maxVectorBytes): ByteArray {
        val length = readVarInt()
        if (length > maxBytes) {
            throw MlsCodecException("Vector length $length exceeds max limit $maxBytes")
        }
        requireAvailable(length)
        val result = data.copyOfRange(pos, pos + length)
        pos += length
        return result
    }

    /** Returns a zero-copy sub-reader bounded to the length-prefixed vector payload. */
    fun readVectorReader(maxBytes: Int = maxVectorBytes): MlsTlsReader {
        val length = readVarInt()
        if (length > maxBytes) {
            throw MlsCodecException("Vector length $length exceeds max limit $maxBytes")
        }
        requireAvailable(length)
        val sliceStart = pos
        pos += length
        return MlsTlsReader(data, sliceStart, pos, maxVectorBytes)
    }

    /** Reads a variable-length vector of structured elements using [itemReader]. */
    fun <T> readVectorItems(
        maxBytes: Int = maxVectorBytes,
        itemReader: (MlsTlsReader) -> T,
    ): List<T> {
        val sub = readVectorReader(maxBytes)
        val items = mutableListOf<T>()
        while (sub.hasRemaining()) {
            val before = sub.position
            items.add(itemReader(sub))
            if (sub.position <= before) {
                throw MlsCodecException("Zero-progress vector item decode at offset $before")
            }
        }
        sub.requireEnd()
        return items
    }

    /** Reads an RFC 9420 `optional<T>` field (presence flag MUST be 0 or 1). */
    fun <T> readOptional(reader: (MlsTlsReader) -> T): T? {
        return when (val present = readUint8()) {
            0 -> null
            1 -> reader(this)
            else -> throw MlsCodecException("Invalid optional presence flag: $present (expected 0 or 1)")
        }
    }

    /** Consumes and returns all remaining bytes in this reader slice. */
    fun readRemainingBytes(): ByteArray {
        val rem = remaining
        if (rem > maxVectorBytes) {
            throw MlsCodecException("Remaining bytes $rem exceed max limit $maxVectorBytes")
        }
        val out = data.copyOfRange(pos, endOffset)
        pos = endOffset
        return out
    }

    /** Throws [MlsCodecException] if any unparsed trailing bytes remain in this slice. */
    fun requireEnd() {
        if (hasRemaining()) {
            throw MlsCodecException("Unexpected trailing bytes: $remaining unparsed byte(s)")
        }
    }

    private fun requireAvailable(needed: Int) {
        if (needed < 0 || needed > remaining) {
            throw MlsCodecException("Unexpected EOF: needed $needed byte(s), only $remaining remaining")
        }
    }
}
