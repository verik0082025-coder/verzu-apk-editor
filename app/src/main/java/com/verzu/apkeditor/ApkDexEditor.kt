package com.verzu.apkeditor

import com.android.apksig.ApkSigner
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.asn1.x500.X500Name
import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileOutputStream
import java.io.FilterOutputStream
import java.io.OutputStream
import java.io.IOException
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Date
import java.util.Locale
import java.util.zip.Adler32
import java.util.zip.CRC32
import java.util.zip.ZipFile
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import java.security.MessageDigest

data class UrlCandidate(
    val dexName: String,
    val stringValue: String,
    val endpoint: String,
    val apiClassFound: Boolean
)

data class ArchiveEntryInfo(
    val name: String,
    val size: Long,
    val kind: String
)

data class ArchiveTextMatch(
    val entryName: String,
    val snippet: String
)

data class ArchiveEndpointMatch(
    val entryName: String,
    val value: String
)

data class ApkAnalysis(
    val dexFiles: List<String>,
    val apiDexFiles: List<String>,
    val candidates: List<UrlCandidate>,
    val archiveEntries: List<ArchiveEntryInfo>,
    val serversJsonMatches: List<ArchiveTextMatch>,
    val archiveEndpointMatches: List<ArchiveEndpointMatch>
)

private data class DexString(
    val value: String,
    val dataOffset: Int,
    val prefixLength: Int,
    val contentLength: Int,
    val allocatedLength: Int
)

private data class SigningIdentity(
    val privateKey: java.security.PrivateKey,
    val certificate: X509Certificate
)

object ApkDexEditor {
    private val endpointRegex = Regex(
        pattern = """(?i)(?:https?|wss?)://[^\s"'<>]+|https?:\\/\\/[^\s"'<>]+|(?:www\.)?dropbox\.com/(?:scl/fi|s|sh|home|request|transfer)/[^\s"'<>]+|(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}(?![0-9])"""
    )
    private val dexNameRegex = Regex("""^classes(?:[0-9]+)?\.dex$""")

    fun inspect(apk: File): ApkAnalysis {
        if (!apk.isFile || !apk.name.endsWith(".apk", ignoreCase = true)) {
            throw IOException("Некорректный APK-файл")
        }

        val dexNames = mutableListOf<String>()
        val apiDexNames = mutableListOf<String>()
        val candidates = mutableListOf<UrlCandidate>()
        val archiveEntries = mutableListOf<ArchiveEntryInfo>()
        val serversMatches = mutableListOf<ArchiveTextMatch>()
        val archiveEndpoints = mutableListOf<ArchiveEndpointMatch>()
        val serversRegex = Regex("""servers\.json""", RegexOption.IGNORE_CASE)
        val rawEndpointRegex = Regex(
            """(?i)(?:https?://[^\\s"'<>]+|(?:[0-9]{1,3}\\.){3}[0-9]{1,3}:[0-9]{1,5})"""
        )

        ZipFile(apk).use { zip ->
            val entries = zip.entries().asSequence()
                .filter { !it.isDirectory }
                .toList()

            for (entry in entries) {
                val lowerName = entry.name.lowercase(Locale.ROOT)
                val kind = when {
                    lowerName.endsWith(".dex") -> "DEX"
                    lowerName.endsWith(".bpc") -> "BPC"
                    lowerName.endsWith(".xml") -> "XML"
                    lowerName.endsWith(".png") || lowerName.endsWith(".jpg") ||
                        lowerName.endsWith(".jpeg") || lowerName.endsWith(".webp") -> "IMAGE"
                    lowerName.endsWith(".json") -> "JSON"
                    lowerName.endsWith(".so") -> "NATIVE"
                    else -> "OTHER"
                }
                archiveEntries += ArchiveEntryInfo(entry.name, entry.size, kind)

                if (serversRegex.containsMatchIn(entry.name)) {
                    serversMatches += ArchiveTextMatch(entry.name, "Совпадение в имени файла")
                }
                if (entry.size > 128L * 1024L * 1024L) continue
                val bytes = zip.getInputStream(entry).use { it.readBytes() }

                if (dexNameRegex.matches(entry.name)) {
                    dexNames += entry.name
                    val strings = readDexStrings(bytes)
                    val hasApiClass = strings.any {
                        it.value == "Lcom/blackhub/bronline/launcher/network/Api;" ||
                            it.value == "com/blackhub/bronline/launcher/network/Api"
                    }
                    if (hasApiClass) apiDexNames += entry.name

                    for (dexString in strings) {
                        if (serversRegex.containsMatchIn(dexString.value)) {
                            serversRegex.findAll(dexString.value).forEach { match ->
                                val from = (match.range.first - 55).coerceAtLeast(0)
                                val to = (match.range.last + 56).coerceAtMost(dexString.value.length)
                                serversMatches += ArchiveTextMatch(
                                    entry.name,
                                    dexString.value.substring(from, to).replace("\\u0000", "")
                                )
                            }
                        }
                        if (!dexString.value.all { it.code in 0x20..0x7E }) continue
                        for (match in endpointRegex.findAll(dexString.value)) {
                            val endpoint = match.value.trimEnd('.', ',', ';', ')', ']', '}')
                            if (endpoint.isBlank()) continue
                            val candidate = UrlCandidate(
                                dexName = entry.name,
                                stringValue = dexString.value,
                                endpoint = endpoint,
                                apiClassFound = hasApiClass
                            )
                            if (candidates.none {
                                    it.dexName == candidate.dexName &&
                                        it.stringValue == candidate.stringValue &&
                                        it.endpoint == candidate.endpoint
                                }) candidates += candidate
                        }
                    }
                } else {
                    val raw = String(bytes, Charsets.ISO_8859_1)
                    serversRegex.findAll(raw).forEach { match ->
                        val from = (match.range.first - 55).coerceAtLeast(0)
                        val to = (match.range.last + 56).coerceAtMost(raw.length)
                        val snippet = raw.substring(from, to)
                            .map { if (it.code in 0x20..0x7E) it else ' ' }
                            .joinToString("")
                            .replace(Regex("\\s+"), " ")
                            .trim()
                        serversMatches += ArchiveTextMatch(entry.name, snippet)
                    }
                    rawEndpointRegex.findAll(raw).forEach { match ->
                        val value = match.value.trimEnd('.', ',', ';', ')', ']', '}')
                        if (value.isNotBlank() && archiveEndpoints.none {
                                it.entryName == entry.name && it.value == value
                            }) {
                            archiveEndpoints += ArchiveEndpointMatch(entry.name, value)
                        }
                    }
                }
            }
        }

        return ApkAnalysis(
            dexFiles = dexNames.sortedBy { dexSortOrder(it) },
            apiDexFiles = apiDexNames,
            candidates = candidates.sortedWith(
                compareByDescending<UrlCandidate> { it.dexName == "classes4.dex" && it.apiClassFound }
                    .thenByDescending { it.apiClassFound }
                    .thenBy { dexSortOrder(it.dexName) }
            ),
            archiveEntries = archiveEntries,
            serversJsonMatches = serversMatches.distinct(),
            archiveEndpointMatches = archiveEndpoints
        )
    }

    fun patchAndSign(
        inputApk: File,
        candidate: UrlCandidate,
        newEndpoint: String,
        workDir: File,
        identityDir: File
    ): File {
        val cleanEndpoint = newEndpoint.trim()
        if (cleanEndpoint.isEmpty()) throw IOException("Новый адрес пустой")
        if (!cleanEndpoint.all { it.code in 0x20..0x7E }) {
            throw IOException("Поддерживаются только ASCII-символы в адресе")
        }
        if (cleanEndpoint.any { it.isWhitespace() }) {
            throw IOException("В адресе не должно быть пробелов")
        }
        val newValue = candidate.stringValue.replaceFirst(candidate.endpoint, cleanEndpoint)
        if (newValue == candidate.stringValue) throw IOException("Адрес не изменился")
        if (newValue.toByteArray(Charsets.UTF_8).size !=
            candidate.stringValue.toByteArray(Charsets.UTF_8).size
        ) {
            throw IOException("Новая строка должна быть ровно той же длины: безопасная замена без перестройки DEX.")
        }

        workDir.mkdirs()
        val unsignedApk = File(workDir, "verzu_unsigned.apk")
        val signedApk = File(workDir, "verzu_signed.apk")
        if (unsignedApk.exists()) unsignedApk.delete()
        if (signedApk.exists()) signedApk.delete()

        var replacements = 0
        ZipFile(inputApk).use { zip ->
            val counter = CountingOutputStream(FileOutputStream(unsignedApk))
            ZipOutputStream(counter).use { output ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    if (isOldSignatureFile(entry.name)) continue

                    var content = zip.getInputStream(entry).use { it.readBytes() }
                    if (entry.name == candidate.dexName) {
                        val patched = patchDexString(content, candidate.stringValue, newValue)
                        replacements += patched.second
                        content = patched.first
                    }

                    val newEntry = ZipEntry(entry.name).apply {
                        time = entry.time
                    }
                    if (entry.method == ZipEntry.STORED) {
                        val crc = CRC32().apply { update(content) }
                        newEntry.method = ZipEntry.STORED
                        newEntry.size = content.size.toLong()
                        newEntry.compressedSize = content.size.toLong()
                        newEntry.crc = crc.value
                        newEntry.extra = alignmentExtra(counter.bytesWritten, entry.name)
                    }
                    output.putNextEntry(newEntry)
                    output.write(content)
                    output.closeEntry()
                }
            }
        }

        if (replacements == 0) {
            unsignedApk.delete()
            throw IOException("Исходная строка не найдена в ${candidate.dexName}; APK не изменён")
        }

        try {
            val identity = loadOrCreateIdentity(identityDir)
            val signerConfig = ApkSigner.SignerConfig.Builder(
                "VERZU APK EDITOR",
                identity.privateKey,
                listOf(identity.certificate)
            ).build()

            ApkSigner.Builder(listOf(signerConfig))
                .setInputApk(unsignedApk)
                .setOutputApk(signedApk)
                .setMinSdkVersion(24)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .build()
                .sign()
        } catch (error: Exception) {
            unsignedApk.delete()
            signedApk.delete()
            throw IOException("Не удалось подписать APK: ${error.message}", error)
        }

        unsignedApk.delete()
        if (!signedApk.isFile || signedApk.length() == 0L) {
            throw IOException("Подписанный APK не создан")
        }
        return signedApk
    }

    private fun patchDexString(
        source: ByteArray,
        oldValue: String,
        newValue: String
    ): Pair<ByteArray, Int> {
        val bytes = source.copyOf()
        val strings = readDexStrings(bytes)
        val matching = strings.filter { it.value == oldValue }
        if (matching.isEmpty()) throw IOException("Строка не найдена в DEX")

        val replacementBytes = newValue.toByteArray(Charsets.UTF_8)
        var changed = 0
        for (item in matching) {
            val newPrefix = encodeUleb128(newValue.length)
            val required = newPrefix.size + replacementBytes.size + 1
            if (required != item.allocatedLength) {
                throw IOException("Для новой строки недостаточно места в DEX")
            }

            var cursor = item.dataOffset
            System.arraycopy(newPrefix, 0, bytes, cursor, newPrefix.size)
            cursor += newPrefix.size
            System.arraycopy(replacementBytes, 0, bytes, cursor, replacementBytes.size)
            cursor += replacementBytes.size
            bytes[cursor] = 0

            val end = item.dataOffset + item.allocatedLength
            for (index in cursor + 1 until end) bytes[index] = 0
            changed++
        }

        updateDexHashes(bytes)
        return bytes to changed
    }

    private fun readDexStrings(bytes: ByteArray): List<DexString> {
        if (bytes.size < 112 ||
            bytes[0] != 'd'.code.toByte() ||
            bytes[1] != 'e'.code.toByte() ||
            bytes[2] != 'x'.code.toByte() ||
            bytes[3] != '\n'.code.toByte()
        ) {
            throw IOException("Повреждённый или неподдерживаемый DEX")
        }

        val stringCount = readUInt(bytes, 56)
        val stringIdsOffset = readUInt(bytes, 60)
        if (stringCount < 0 || stringCount > 500_000 ||
            stringIdsOffset < 0 ||
            stringIdsOffset.toLong() + stringCount.toLong() * 4L > bytes.size
        ) {
            throw IOException("Некорректная таблица строк DEX")
        }

        val result = ArrayList<DexString>(stringCount)
        for (index in 0 until stringCount) {
            val stringDataOffset = readUInt(bytes, stringIdsOffset + index * 4)
            if (stringDataOffset < 0 || stringDataOffset >= bytes.size) continue

            val prefix = readUleb128(bytes, stringDataOffset)
            val contentStart = stringDataOffset + prefix.second
            var terminator = contentStart
            while (terminator < bytes.size && bytes[terminator].toInt() != 0) {
                terminator++
            }
            if (terminator >= bytes.size) continue

            val value = String(
                bytes,
                contentStart,
                terminator - contentStart,
                Charsets.UTF_8
            )
            result += DexString(
                value = value,
                dataOffset = stringDataOffset,
                prefixLength = prefix.second,
                contentLength = terminator - contentStart,
                allocatedLength = terminator + 1 - stringDataOffset
            )
        }
        return result
    }

    private fun readUleb128(bytes: ByteArray, offset: Int): Pair<Int, Int> {
        var result = 0
        var shift = 0
        var cursor = offset
        while (cursor < bytes.size && shift < 35) {
            val value = bytes[cursor].toInt() and 0xFF
            cursor++
            result = result or ((value and 0x7F) shl shift)
            if ((value and 0x80) == 0) return result to (cursor - offset)
            shift += 7
        }
        throw IOException("Некорректная ULEB128-строка в DEX")
    }

    private fun encodeUleb128(value: Int): ByteArray {
        var remaining = value
        val output = ArrayList<Byte>(5)
        do {
            var next = remaining and 0x7F
            remaining = remaining ushr 7
            if (remaining != 0) next = next or 0x80
            output += next.toByte()
        } while (remaining != 0)
        return output.toByteArray()
    }

    private fun updateDexHashes(bytes: ByteArray) {
        if (bytes.size < 112) throw IOException("Некорректный размер DEX")
        val sha1 = MessageDigest.getInstance("SHA-1")
            .digest(bytes.copyOfRange(32, bytes.size))
        System.arraycopy(sha1, 0, bytes, 12, sha1.size)

        val adler = Adler32()
        adler.update(bytes, 12, bytes.size - 12)
        writeUInt(bytes, 8, adler.value.toInt())
    }

    private fun readUInt(bytes: ByteArray, offset: Int): Int {
        if (offset < 0 || offset + 4 > bytes.size) throw IOException("Выход за границы DEX")
        return (bytes[offset].toInt() and 0xFF) or
            ((bytes[offset + 1].toInt() and 0xFF) shl 8) or
            ((bytes[offset + 2].toInt() and 0xFF) shl 16) or
            ((bytes[offset + 3].toInt() and 0xFF) shl 24)
    }

    private fun writeUInt(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = value.toByte()
        bytes[offset + 1] = (value ushr 8).toByte()
        bytes[offset + 2] = (value ushr 16).toByte()
        bytes[offset + 3] = (value ushr 24).toByte()
    }

    private class CountingOutputStream(output: OutputStream) : FilterOutputStream(output) {
        var bytesWritten: Long = 0
            private set

        override fun write(value: Int) {
            out.write(value)
            bytesWritten++
        }

        override fun write(buffer: ByteArray, offset: Int, length: Int) {
            out.write(buffer, offset, length)
            bytesWritten += length
        }
    }

    private fun alignmentExtra(currentOffset: Long, entryName: String): ByteArray {
        val nameLength = entryName.toByteArray(Charsets.UTF_8).size
        val alignment = if (entryName.endsWith(".so", ignoreCase = true)) 16_384L else 4L
        val baseOffset = currentOffset + 30L + nameLength.toLong() + 4L
        val padding = ((alignment - (baseOffset % alignment)) % alignment).toInt()
        if (padding == 0) return ByteArray(0)
        return byteArrayOf(
            0x35, 0xD9.toByte(), padding.toByte(), 0
        ) + ByteArray(padding)
    }

    private fun isOldSignatureFile(name: String): Boolean {
        val normalized = name.replace('\\', '/').uppercase(Locale.ROOT)
        if (!normalized.startsWith("META-INF/")) return false
        val fileName = normalized.substringAfterLast('/')
        return fileName == "MANIFEST.MF" ||
            fileName.endsWith(".SF") ||
            fileName.endsWith(".RSA") ||
            fileName.endsWith(".DSA") ||
            fileName.endsWith(".EC") ||
            fileName.startsWith("SIG-")
    }

    private fun dexSortOrder(name: String): Int {
        if (name == "classes.dex") return 1
        return name.removePrefix("classes").removeSuffix(".dex").toIntOrNull() ?: 999
    }

    private fun loadOrCreateIdentity(directory: File): SigningIdentity {
        directory.mkdirs()
        val keyFile = File(directory, "verzu-signing-key.pk8")
        val certFile = File(directory, "verzu-signing-cert.der")

        if (keyFile.exists() && certFile.exists()) {
            val privateKey = KeyFactory.getInstance("RSA")
                .generatePrivate(PKCS8EncodedKeySpec(keyFile.readBytes()))
            val certificate = CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(certFile.readBytes())) as X509Certificate
            return SigningIdentity(privateKey, certificate)
        }

        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(2048, SecureRandom())
        val pair = generator.generateKeyPair()
        val now = Date()
        val expires = Date(now.time + 10L * 365L * 24L * 60L * 60L * 1000L)
        val name = X500Name("CN=VERZU APK EDITOR")
        val serial = BigInteger(160, SecureRandom()).abs().add(BigInteger.ONE)
        val builder = JcaX509v3CertificateBuilder(
            name,
            serial,
            now,
            expires,
            name,
            pair.public
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA").build(pair.private)
        val holder = builder.build(signer)
        val certificate = JcaX509CertificateConverter().getCertificate(holder)

        keyFile.writeBytes(pair.private.encoded)
        certFile.writeBytes(certificate.encoded)
        return SigningIdentity(pair.private, certificate)
    }
}
