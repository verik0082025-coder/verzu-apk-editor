package com.verzu.apkeditor

import android.content.Context
import java.io.File
import java.io.IOException

object PawnCompiler {
    init {
        System.loadLibrary("pawnc")
        System.loadLibrary("pawnjni")
    }

    private external fun compileNative(
        sourcePath: String,
        includePath: String,
        outputPath: String
    ): Int

    fun compile(context: Context, source: File, outputDir: File): File {
        if (!source.isFile || !source.name.endsWith(".pwn", true)) {
            throw IOException("Выбери исходный файл .pwn")
        }
        val abi = android.os.Build.SUPPORTED_ABIS.firstOrNull()
        if (abi != "arm64-v8a") {
            throw IOException("Встроенный Pawn compiler собран только для arm64-v8a. Обнаружен ABI: $abi")
        }

        val includeDir = File(context.filesDir, "pawn-runtime/include")
        includeDir.mkdirs()
        copyAssetTree(context, "pawn/include", includeDir)

        outputDir.mkdirs()
        val output = File(outputDir, source.nameWithoutExtension + ".amx")
        if (output.exists()) output.delete()

        val result = try {
            compileNative(source.absolutePath, includeDir.absolutePath, output.absolutePath)
        } catch (error: UnsatisfiedLinkError) {
            throw IOException("Не удалось загрузить JNI Pawn compiler: ${error.message}", error)
        }

        if (result != 0 || !output.isFile || output.length() == 0L) {
            throw IOException("Pawn compiler завершился с кодом $result. Проверь синтаксис PWN и include-файлы.")
        }
        return output
    }

    private fun copyAssetTree(context: Context, assetPath: String, target: File) {
        val children = context.assets.list(assetPath) ?: emptyArray()
        for (child in children) {
            val childPath = "$assetPath/$child"
            val nested = context.assets.list(childPath) ?: emptyArray()
            if (nested.isNotEmpty()) {
                val dir = File(target, child)
                dir.mkdirs()
                copyAssetTree(context, childPath, dir)
            } else {
                val file = File(target, child)
                file.parentFile?.mkdirs()
                context.assets.open(childPath).use { input ->
                    file.outputStream().use { output -> input.copyTo(output) }
                }
            }
        }
    }
}
