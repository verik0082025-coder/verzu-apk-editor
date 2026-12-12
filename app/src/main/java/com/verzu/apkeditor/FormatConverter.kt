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
    DFF_TO_MOD("DFF ’n MOD", "dff", "mod")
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

    private fun hasZipSignature(file: File): Boolean {
        val header = ByteArray(4)
        file.inputStream().use { if (it.read(header) != 4) return false }
        return header[0] == 0x50.toByte() && header[1] == 0x4B.toByte() &&
            (header[2] == 0x03.toByte() || header[2] == 0x05.toByte() || header[2] == 0x07.toByte())
    }
}
