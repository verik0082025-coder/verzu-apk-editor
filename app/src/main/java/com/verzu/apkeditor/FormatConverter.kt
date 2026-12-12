package com.verzu.apkeditor

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Picture
import com.caverock.androidsvg.SVG
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.util.Base64
import java.util.zip.ZipFile

enum class ConversionMode(val label: String, val inputExt: String, val outputExt: String) {
    PNG_TO_SVG("PNG ’n XML (SVG)", "png", "svg"),
    SVG_TO_PNG("XML (SVG) ’n PNG", "svg", "png"),
    ZIP_TO_BPC("ZIP ’n BPC", "zip", "bpc"),
    BPC_TO_ZIP("BPC ’n ZIP", "bpc", "zip"),
    BTX_TO_PNG("BTX ’n PNG", "btx", "png"),
    PNG_TO_BTX("PNG ’n BTX", "png", "btx"),
    MOD_TO_DFF("MOD ’n DFF", "mod", "dff"),
    DFF_TO_MOD("DFF ’n MOD", "dff", "mod"),
    AMX_TO_PWN("AMX → PWN (черновой разбор)", "amx", "pwn"),
    PWN_TO_AMX("PWN → AMX (Pawn compiler)", "pwn", "amx")
}

object FormatConverter {
    fun convert(input: File, mode: ConversionMode, outputDir: File): File {
        if (!input.isFile || !input.name.endsWith(".${mode.inputExt}", true)) {
            throw IOException("Для операции ${mode.label} выбери файл .${mode.inputExt}")
        }
        outputDir.mkdirs()
        val output = File(outputDir, input.name.substringBeforeLast('.') + ".${mode.outputExt}")
        when (mode) {
            ConversionMode.PNG_TO_SVG -> pngToSvg(input, output)
            ConversionMode.SVG_TO_PNG -> svgToPng(input, output)
            ConversionMode.BPC_TO_ZIP -> {
                if (!hasZipSignature(input)) {
                    throw IOException("Этот BPC не является ZIP-контейнером. Нужен анализ его внутреннего формата.")
                }
                input.copyTo(output, overwrite = true)
            }
            ConversionMode.ZIP_TO_BPC -> {
                throw IOException("ZIP → игровой BPC требует точного описания формата BPC. Простое переименование не создаёт совместимый BPC.")
            }
            ConversionMode.BTX_TO_PNG,
            ConversionMode.PNG_TO_BTX,
            ConversionMode.MOD_TO_DFF,
            ConversionMode.DFF_TO_MOD -> {
                throw IOException("Для этой пары нужен декодер конкретного игрового формата. Конвертация пока не подключена.")
            }
            ConversionMode.AMX_TO_PWN -> amxToPwnReport(input, output)
            ConversionMode.PWN_TO_AMX -> throw IOException("Для компиляции нужен встроенный Android Pawn compiler.")
        }
        return output
    }

    private fun pngToSvg(input: File, output: File) {
        val bytes = input.readBytes()
        val encoded = android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)
        val svg = """<svg xmlns="http://www.w3.org/2000/svg" width="100%" height="100%" viewBox="0 0 1 1"><image width="1" height="1" href="data:image/png;base64,$encoded" xmlns:xlink="http://www.w3.org/1999/xlink" xlink:href="data:image/png;base64,$encoded"/></svg>"""
        output.writeText(svg, Charsets.UTF_8)
    }

    private fun svgToPng(input: File, output: File) {
        val svg = SVG.getFromString(input.readText(Charsets.UTF_8))
        val picture = svg.renderToPicture(1024, 1024)
        val bitmap = Bitmap.createBitmap(1024, 1024, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bitmap)
        canvas.drawPicture(picture)
        output.outputStream().use { stream ->
            if (!bitmap.compress(Bitmap.CompressFormat.PNG, 100, stream)) {
                throw IOException("Не удалось сохранить PNG")
            }
        }
        bitmap.recycle()
    }

    /**
     * Exports a structural report as .pwn. This is not a true bytecode decompiler.
     */
    private fun amxToPwnReport(input: File, output: File) {
        val bytes = input.readBytes()
        if (bytes.size < 56) throw IOException("Файл слишком мал для стандартного AMX-заголовка")
        fun u8(i: Int) = bytes[i].toInt() and 0xFF
        fun i16(i: Int): Int = u8(i) or (u8(i + 1) shl 8)
        fun i32(i: Int): Int = u8(i) or (u8(i + 1) shl 8) or
            (u8(i + 2) shl 16) or (u8(i + 3) shl 24)

        val magic = i16(4)
        if (magic != 0xF1E0) {
            throw IOException("Неизвестная сигнатура AMX (magic=0x${magic.toString(16)}). Возможна упаковка, шифрование или другой формат.")
        }
        val declaredSize = i32(0)
        val fileVersion = u8(6)
        val amxVersion = u8(7)
        val flags = i16(8)
        val defSize = i16(10)
        val offsets = listOf("COD" to 12, "DAT" to 16, "HEA" to 20, "STP" to 24,
            "CIP" to 28, "PUBLICS" to 32, "NATIVES" to 36, "LIBRARIES" to 40,
            "PUBVARS" to 44, "TAGS" to 48, "NAMETABLE" to 52)

        val strings = ArrayList<String>()
        val current = StringBuilder()
        for (b in bytes) {
            val ch = b.toInt() and 0xFF
            if (ch in 32..126) current.append(ch.toChar())
            else {
                if (current.length >= 4) strings.add(current.toString())
                current.setLength(0)
            }
        }
        if (current.length >= 4) strings.add(current.toString())
        val uniqueStrings = strings.distinct().take(500)

        val report = buildString {
            appendLine("// VERZU AMX ANALYSIS REPORT")
            appendLine("// Input: ${input.name}")
            appendLine("// This is a structural report, NOT recovered Pawn source.")
            appendLine()
            appendLine("// Header")
            appendLine("// Declared size: $declaredSize")
            appendLine("// Actual size: ${bytes.size}")
            appendLine("// File version: $fileVersion")
            appendLine("// AMX version: $amxVersion")
            appendLine("// Flags: 0x${flags.toString(16)}")
            appendLine("// Definition size: $defSize")
            offsets.forEach { (name, offset) -> appendLine("// $name offset: ${i32(offset)}") }
            appendLine()
            appendLine("// Printable strings found")
            uniqueStrings.forEach { value ->
                appendLine("// " + value.replace("\\", "/").replace("\"", "'"))
            }
            if (uniqueStrings.isEmpty()) appendLine("// No printable strings found.")
            appendLine()
            appendLine("// No executable Pawn functions were reconstructed.")
        }
        output.writeText(report, Charsets.UTF_8)
    }

    private fun hasZipSignature(file: File): Boolean {
        val header = ByteArray(4)
        file.inputStream().use { if (it.read(header) != 4) return false }
        return header[0] == 0x50.toByte() && header[1] == 0x4B.toByte() &&
            (header[2] == 0x03.toByte() || header[2] == 0x05.toByte() || header[2] == 0x07.toByte())
    }
}
