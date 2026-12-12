package com.verzu.apkeditor

import android.content.Context
import java.io.File
import java.io.IOException

object PawnCompiler {
    fun compile(context: Context, source: File, outputDir: File): File {
        if (!source.isFile || !source.name.endsWith(".pwn", true)) {
            throw IOException("Выбери исходный файл .pwn")
        }
        val abi = android.os.Build.SUPPORTED_ABIS.firstOrNull()
        if (abi != "arm64-v8a") {
            throw IOException("Встроенный Pawn compiler сейчас собран только для arm64-v8a. Обнаружен ABI: ${abi}")
        }
        val root = File(context.filesDir, "pawn-runtime")
        val binDir = File(root, "bin")
        val includeDir = File(root, "include")
        binDir.mkdirs()
        includeDir.mkdirs()
        val executable = File(binDir, "pawncc")
        val library = File(binDir, "libpawnc.so")
        copyAsset(context, "pawn/arm64-v8a/pawncc", executable)
        copyAsset(context, "pawn/arm64-v8a/libpawnc.so", library)
        copyAssetTree(context, "pawn/include", includeDir)
        if (!executable.setExecutable(true, true) && !executable.canExecute()) {
            throw IOException("Android не разрешил запуск встроенного компилятора")
        }
        outputDir.mkdirs()
        val output = File(outputDir, source.nameWithoutExtension + ".amx")
        if (output.exists()) output.delete()
        val process = ProcessBuilder(
            executable.absolutePath,
            source.absolutePath,
            "-Z",
            "-O3",
            "-i${includeDir.absolutePath}${File.separator}",
            "-o${output.absolutePath}"
        ).directory(source.parentFile ?: outputDir).redirectErrorStream(true)
        process.environment()["LD_LIBRARY_PATH"] = binDir.absolutePath
        try {
            val running = process.start()
            val log = running.inputStream.bufferedReader().use { it.readText() }
            val exitCode = running.waitFor()
            if (exitCode != 0 || !output.isFile || output.length() == 0L) {
                throw IOException("Pawn compiler завершился с кодом $exitCode.\n$log")
            }
        } catch (e: IOException) {
            throw IOException("Не удалось запустить Pawn compiler: ${e.message}", e)
        }
        return output
    }

    private fun copyAsset(context: Context, assetPath: String, target: File) {
        try {
            context.assets.open(assetPath).use { input ->
                target.outputStream().use { output -> input.copyTo(output) }
            }
        } catch (e: Exception) {
            throw IOException("В APK не найден встроенный компилятор ($assetPath). Проверь сборку Android NDK.", e)
        }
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
