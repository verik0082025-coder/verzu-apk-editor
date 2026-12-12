package com.verzu.apkeditor

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Divider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = Color(0xFFB8A0FF),
                    secondary = Color(0xFF8F74E8),
                    background = Color(0xFF101018),
                    surface = Color(0xFF1A1A26)
                )
            ) {
                ApkEditorScreen()
            }
        }
    }

    @Composable
    private fun ApkEditorScreen() {
        val scope = rememberCoroutineScope()
        var sourceFile by remember { mutableStateOf<File?>(null) }
        var sourceName by remember { mutableStateOf("APK не выбран") }
        var analysis by remember { mutableStateOf<ApkAnalysis?>(null) }
        var selected by remember { mutableStateOf<UrlCandidate?>(null) }
        var replacement by remember { mutableStateOf("") }
        var status by remember { mutableStateOf("Выбери APK для анализа.") }
        var busy by remember { mutableStateOf(false) }
        var showServersMatches by remember { mutableStateOf(false) }
        var showArchive by remember { mutableStateOf(false) }
        var showHackTools by remember { mutableStateOf(false) }
        var conversionMode by remember { mutableStateOf(ConversionMode.PNG_TO_SVG) }
        var conversionInput by remember { mutableStateOf<File?>(null) }
        var conversionOutput by remember { mutableStateOf<File?>(null) }
        var conversionStatus by remember { mutableStateOf("Выбери формат конвертации.") }

        val openConversionFile = rememberLauncherForActivityResult(
            contract = ActivityResultContracts.OpenDocument()
        ) { uri: Uri? ->
            if (uri != null) {
                scope.launch {
                    busy = true
                    conversionOutput = null
                    try {
                        val copied = withContext(Dispatchers.IO) {
                            val target = File(cacheDir, "convert_input.${conversionMode.inputExt}")
                            contentResolver.openInputStream(uri)?.use { input ->
                                target.outputStream().use { output -> input.copyTo(output) }
                            } ?: throw IOException("Не удалось открыть выбранный файл")
                            target
                        }
                        conversionInput = copied
                        conversionStatus = "Файл выбран: ${copied.name}. Нажми «КОНВЕРТИРОВАТЬ»."
                    } catch (error: Exception) {
                        conversionStatus = "Ошибка: ${error.message}"
                    } finally {
                        busy = false
                    }
                }
            }
        }

        val saveConversion = rememberLauncherForActivityResult(
            contract = ActivityResultContracts.CreateDocument("application/octet-stream")
        ) { uri: Uri? ->
            val outputFile = conversionOutput
            if (uri != null && outputFile != null) {
                scope.launch {
                    busy = true
                    try {
                        withContext(Dispatchers.IO) {
                            contentResolver.openOutputStream(uri, "w")?.use { out ->
                                outputFile.inputStream().use { it.copyTo(out) }
                            } ?: throw IOException("Не удалось сохранить результат")
                        }
                        conversionStatus = "Готово: ${outputFile.name} сохранён."
                    } catch (error: Exception) {
                        conversionStatus = "Ошибка сохранения: ${error.message}"
                    } finally {
                        busy = false
                    }
                }
            }
        }

        val openApk = rememberLauncherForActivityResult(
            contract = ActivityResultContracts.OpenDocument()
        ) { uri: Uri? ->
            if (uri != null) {
                scope.launch {
                    busy = true
                    analysis = null
                    selected = null
                    sourceFile = null
                    status = "Копирую APK в локальное хранилище…"
                    try {
                        val displayName = queryDisplayName(uri)
                        if (!displayName.endsWith(".apk", ignoreCase = true)) {
                            throw IOException("Выбранный файл не имеет расширения .apk")
                        }
                        val copied = withContext(Dispatchers.IO) {
                            copyUriToCache(this@MainActivity, uri)
                        }
                        status = "Анализирую DEX-файлы…"
                        val result = withContext(Dispatchers.IO) {
                            ApkDexEditor.inspect(copied)
                        }
                        sourceFile = copied
                        sourceName = displayName
                        analysis = result
                        selected = result.candidates.firstOrNull {
                            it.dexName == "classes4.dex" && it.apiClassFound
                        } ?: result.candidates.firstOrNull { it.apiClassFound }
                            ?: result.candidates.firstOrNull()
                        replacement = selected?.endpoint.orEmpty()
                        status = if (result.candidates.isEmpty()) {
                            "DEX-файлы найдены, URL-кандидаты не обнаружены."
                        } else {
                            "Анализ завершён. Выбери адрес и укажи новый."
                        }
                    } catch (error: Exception) {
                        status = "Ошибка: ${error.message ?: "не удалось прочитать APK"}"
                    } finally {
                        busy = false
                    }
                }
            }
        }

        val saveApk = rememberLauncherForActivityResult(
            contract = ActivityResultContracts.CreateDocument("application/vnd.android.package-archive")
        ) { uri: Uri? ->
            val input = sourceFile
            val candidate = selected
            val newEndpoint = replacement.trim()
            if (uri != null && input != null && candidate != null) {
                scope.launch {
                    busy = true
                    status = "Изменяю DEX и подписываю APK…"
                    try {
                        val resultFile = withContext(Dispatchers.IO) {
                            ApkDexEditor.patchAndSign(
                                inputApk = input,
                                candidate = candidate,
                                newEndpoint = newEndpoint,
                                workDir = cacheDir,
                                identityDir = filesDir
                            )
                        }
                        withContext(Dispatchers.IO) {
                            contentResolver.openOutputStream(uri, "w")?.use { output ->
                                resultFile.inputStream().use { inputStream ->
                                    inputStream.copyTo(output)
                                }
                            } ?: throw IOException("Не удалось открыть файл для сохранения")
                        }
                        status = "Готово: изменённая копия сохранена. Исходный APK не затронут."
                    } catch (error: Exception) {
                        status = "Не удалось собрать APK: ${error.message ?: "неизвестная ошибка"}"
                    } finally {
                        busy = false
                    }
                }
            }
        }

        Surface(
            modifier = Modifier.fillMaxSize(),
            color = Color(0xFF101018)
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 18.dp, vertical = 22.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Text(
                    text = "VERZU APK EDITOR",
                    color = Color(0xFFE9E2FF),
                    fontSize = 25.sp,
                    fontWeight = FontWeight.Black
                )
                Text(
                    text = "Локальный редактор APK · версия 0.1",
                    color = Color(0xFFAAA5BA),
                    fontSize = 13.sp
                )

                Button(
                    onClick = { openApk.launch(arrayOf("*/*")) },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("ВЫБРАТЬ APK")
                }

                Button(
                    onClick = { showHackTools = !showHackTools },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(if (showHackTools) "ЗАКРЫТЬ ИНСТРУМЕНТЫ" else "ВЗЛОМ")
                }

                Button(
                    onClick = {
                        val launchIntent = packageManager.getLaunchIntentForPackage("com.verzu.hacklab")
                        if (launchIntent != null) {
                            startActivity(launchIntent)
                        } else {
                            startActivity(
                                Intent(
                                    Intent.ACTION_VIEW,
                                    Uri.parse("https://github.com/verik0082025-coder/VERZU-HACK-LAB")
                                )
                            )
                        }
                    },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("VERZU HACK LAB · АВТОАНАЛИЗ APK")
                }

                if (showHackTools) {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        colors = CardDefaults.cardColors(containerColor = Color(0xFF211B32)),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        Column(
                            Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(9.dp)
                        ) {
                            Text(
                                "ИНСТРУМЕНТЫ МОДИФИКАЦИИ APK",
                                color = Color(0xFFE9E2FF),
                                fontWeight = FontWeight.Bold
                            )
                            Text("DEX EDITOR — поиск IP, URL, servers.json и изменение поддерживаемых строк. Открывай APK и используй список найденных адресов ниже.", color = Color.White, fontSize = 12.sp)
                            Divider(color = Color(0xFF49405D))
                            Text("LIBRARY EDITOR — просмотр и поиск строк в libplugin.so. Редактирование .so пока не реализовано.", color = Color.White, fontSize = 12.sp)
                            Divider(color = Color(0xFF49405D))
                            Text("RESOURCE EDITOR — замена изображений, иконок и XML пока не реализована.", color = Color.White, fontSize = 12.sp)
                            Divider(color = Color(0xFF49405D))
                            Text("BPC EXPLORER — просмотр списка BPC-файлов внутри APK. Распаковка и экспорт пока не реализованы.", color = Color.White, fontSize = 12.sp)
                            Divider(color = Color(0xFF49405D))
                            Text("REBUILD APK — пересборка и новая подпись доступны при изменении поддерживаемой DEX-строки.", color = Color.White, fontSize = 12.sp)
                            Divider(color = Color(0xFF49405D))
                            Text("РЕДАКТОР DEX", color = Color(0xFFE9E2FF), fontWeight = FontWeight.Bold)
                            val hackAnalysis = analysis
                            if (hackAnalysis == null) {
                                Text("Сначала выбери APK и дождись анализа.", color = Color(0xFFBFB8D2), fontSize = 12.sp)
                            } else if (hackAnalysis.candidates.isEmpty()) {
                                Text("В DEX не найдено подходящих IP или URL.", color = Color(0xFFBFB8D2), fontSize = 12.sp)
                            } else {
                                Text("Выбери строку для изменения:", color = Color(0xFFBFB8D2), fontSize = 12.sp)
                                hackAnalysis.candidates.take(60).forEach { candidate ->
                                    Button(
                                        onClick = {
                                            selected = candidate
                                            replacement = candidate.endpoint
                                        },
                                        modifier = Modifier.fillMaxWidth(),
                                        enabled = !busy
                                    ) {
                                        Text(
                                            "${candidate.dexName}: ${candidate.endpoint}",
                                            fontSize = 10.sp,
                                            maxLines = 2
                                        )
                                    }
                                }
                                val hackChosen = selected
                                if (hackChosen != null) {
                                    Text("Исходное значение: ${hackChosen.endpoint}", color = Color.White, fontSize = 11.sp)
                                    OutlinedTextField(
                                        value = replacement,
                                        onValueChange = { replacement = it },
                                        modifier = Modifier.fillMaxWidth(),
                                        label = { Text("Новое IP / URL") },
                                        singleLine = false
                                    )
                                    val hackNewString = hackChosen.stringValue.replaceFirst(hackChosen.endpoint, replacement.trim())
                                    val hackFits = hackNewString.toByteArray(Charsets.UTF_8).size ==
                                        hackChosen.stringValue.toByteArray(Charsets.UTF_8).size &&
                                        hackNewString.all { it.code in 0x20..0x7E }
                                    Text(
                                        if (hackFits) "Длина подходит для текущего DEX-редактора."
                                        else "Текущий DEX-редактор принимает только ASCII-строку той же длины.",
                                        color = if (hackFits) Color(0xFF9CDDB3) else Color(0xFFFFB27D),
                                        fontSize = 11.sp
                                    )
                                    Button(
                                        onClick = {
                                            saveApk.launch(
                                                sourceName.substringBeforeLast('.', sourceName) + "_VERZU.apk"
                                            )
                                        },
                                        enabled = !busy && hackFits && replacement.trim().isNotEmpty() &&
                                            replacement.trim() != hackChosen.endpoint,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text("ПРИМЕНИТЬ И СОБРАТЬ APK")
                                    }
                                }
                            }
                        }
                    }
                }

                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF1A1A26)),
                    shape = RoundedCornerShape(16.dp)
                ) {
                    Column(Modifier.padding(15.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Выбранный файл", color = Color(0xFFAAA5BA), fontSize = 12.sp)
                        Text(sourceName, color = Color.White, fontWeight = FontWeight.SemiBold)
                        Text(
                            text = status,
                            color = if (status.startsWith("Ошибка") || status.startsWith("Не удалось")) Color(0xFFFF9A9A) else Color(0xFFBFB8D2),
                            fontSize = 13.sp
                        )
                    }
                }

                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = Color(0xFF1A1A26)),
                    shape = RoundedCornerShape(16.dp)
                ) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                        Text("КОНВЕРТЕР ФОРМАТОВ", color = Color(0xFFE9E2FF), fontWeight = FontWeight.Bold)
                        val conversionRows = listOf(
                            listOf(ConversionMode.BTX_TO_PNG, ConversionMode.PNG_TO_BTX),
                            listOf(ConversionMode.MOD_TO_DFF, ConversionMode.DFF_TO_MOD),
                            listOf(ConversionMode.ZIP_TO_BPC, ConversionMode.BPC_TO_ZIP),
                            listOf(ConversionMode.PNG_TO_SVG, ConversionMode.SVG_TO_PNG),
                            listOf(ConversionMode.AMX_TO_PWN, ConversionMode.PWN_TO_AMX)
                        )
                        conversionRows.forEach { rowModes ->
                            Row(horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                                rowModes.forEach { mode ->
                                    Button(
                                        onClick = {
                                            conversionMode = mode
                                            conversionInput = null
                                            conversionOutput = null
                                            conversionStatus = "Выбрано: ${mode.label}. Теперь выбери файл."
                                            openConversionFile.launch(
                                                when (mode.inputExt) {
                                                    "png" -> arrayOf("image/png")
                                                    "svg" -> arrayOf("image/svg+xml", "text/xml", "application/xml", "*/*")
                                                    "pwn" -> arrayOf("text/plain", "application/octet-stream", "*/*")
                                                    else -> arrayOf("*/*")
                                                }
                                            )
                                        },
                                        enabled = !busy,
                                        modifier = Modifier.weight(1f)
                                    ) { Text(mode.label, fontSize = 10.sp) }
                                }
                            }
                        }
                        Text(conversionStatus, color = Color(0xFFBFB8D2), fontSize = 12.sp)
                        Button(
                            onClick = {
                                val input = conversionInput
                                if (input != null) {
                                    scope.launch {
                                        busy = true
                                        try {
                                            val output = withContext(Dispatchers.IO) {
                                                if (conversionMode == ConversionMode.PWN_TO_AMX) {
                                                    PawnCompiler.compile(this@MainActivity, input, cacheDir)
                                                } else {
                                                    FormatConverter.convert(input, conversionMode, cacheDir)
                                                }
                                            }
                                            conversionOutput = output
                                            conversionStatus = "Результат готов: ${output.name}"
                                            saveConversion.launch(output.name)
                                        } catch (error: Exception) {
                                            conversionStatus = "Конвертация не выполнена: ${error.message}"
                                        } finally {
                                            busy = false
                                        }
                                    }
                                }
                            },
                            enabled = !busy && conversionInput != null,
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("КОНВЕРТИРОВАТЬ И СОХРАНИТЬ") }
                    }
                }

                val currentAnalysis = analysis
                if (currentAnalysis != null) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        InfoCard("DEX-файлы", currentAnalysis.dexFiles.size.toString(), Modifier.weight(1f))
                        InfoCard("URL-кандидаты", currentAnalysis.candidates.size.toString(), Modifier.weight(1f))
                        InfoCard("Api-класс", if (currentAnalysis.apiDexFiles.isEmpty()) "нет" else "найден", Modifier.weight(1f))
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { showServersMatches = !showServersMatches },
                            modifier = Modifier.weight(1f)
                        ) { Text("НАЙТИ servers.json") }
                        Button(
                            onClick = { showArchive = !showArchive },
                            modifier = Modifier.weight(1f)
                        ) { Text("ФАЙЛЫ APK") }
                    }

                    if (showServersMatches) {
                        Text(
                            "Все совпадения servers.json: ${currentAnalysis.serversJsonMatches.size}",
                            color = Color(0xFFBFAEFF),
                            fontWeight = FontWeight.Bold
                        )
                        if (currentAnalysis.serversJsonMatches.isEmpty()) {
                            Text(
                                "servers.json не найден в именах файлов и доступных строках архива.",
                                color = Color(0xFFAAA5BA),
                                fontSize = 12.sp
                            )
                        } else {
                            currentAnalysis.serversJsonMatches.take(30).forEach { match ->
                                Text(
                                    "${match.entryName}\n${match.snippet}",
                                    color = Color(0xFFD8D2E8),
                                    fontSize = 11.sp
                                )
                            }
                        }
                    }

                    if (showArchive) {
                        val bpcCount = currentAnalysis.archiveEntries.count { it.kind == "BPC" }
                        val xmlCount = currentAnalysis.archiveEntries.count { it.kind == "XML" }
                        val imageCount = currentAnalysis.archiveEntries.count { it.kind == "IMAGE" }
                        Text(
                            "Содержимое APK: ${currentAnalysis.archiveEntries.size} файлов · BPC: $bpcCount · XML: $xmlCount · изображения: $imageCount",
                            color = Color(0xFFBFAEFF),
                            fontWeight = FontWeight.Bold,
                            fontSize = 12.sp
                        )
                        currentAnalysis.archiveEntries.take(35).forEach { item ->
                            Text(
                                "${item.kind} · ${item.name} · ${item.size} байт",
                                color = Color(0xFFAAA5BA),
                                fontSize = 11.sp
                            )
                        }
                    }

                    if (currentAnalysis.archiveEndpointMatches.isNotEmpty()) {
                        Text(
                            "Адреса в ресурсах APK (только просмотр)",
                            color = Color.White,
                            fontWeight = FontWeight.Bold
                        )
                        currentAnalysis.archiveEndpointMatches.take(20).forEach { match ->
                            Text(
                                "${match.entryName}: ${match.value}",
                                color = Color(0xFFD8D2E8),
                                fontSize = 11.sp
                            )
                        }
                    }

                    Text("Найденные адреса", color = Color.White, fontWeight = FontWeight.Bold)
                    if (currentAnalysis.candidates.isEmpty()) {
                        Text(
                            "В открытых DEX-строках адреса не найдены. Возможно, адрес собирается из частей или хранится в другом месте.",
                            color = Color(0xFFAAA5BA),
                            fontSize = 13.sp
                        )
                    } else {
                        Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
                            currentAnalysis.candidates.forEach { item ->
                                val isSelected = selected == item
                                Card(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            selected = item
                                            replacement = item.endpoint
                                        },
                                    colors = CardDefaults.cardColors(
                                        containerColor = if (isSelected) Color(0xFF332A4F) else Color(0xFF1A1A26)
                                    ),
                                    shape = RoundedCornerShape(12.dp)
                                ) {
                                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                        Text(
                                            text = "${item.dexName} · ${if (item.apiClassFound) "Api найден в этом DEX" else "класс Api не отмечен"}",
                                            color = Color(0xFFBFAEFF),
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.SemiBold
                                        )
                                        Text(item.endpoint, color = Color.White, fontSize = 13.sp)
                                    }
                                }
                            }
                        }

                        val chosen = selected
                        if (chosen != null) {
                            Divider(color = Color(0xFF343142))
                            Text("Новый URL / IP", color = Color.White, fontWeight = FontWeight.Bold)
                            OutlinedTextField(
                                value = replacement,
                                onValueChange = { replacement = it },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                                label = { Text("Например, https://server.example:7777") }
                            )
                            val newString = chosen.stringValue.replaceFirst(chosen.endpoint, replacement.trim())
                            val fits = newString.toByteArray(Charsets.UTF_8).size ==
                                chosen.stringValue.toByteArray(Charsets.UTF_8).size &&
                                newString.all { it.code in 0x20..0x7E }
                            Text(
                                text = if (fits) {
                                    "Новая строка той же длины: структура DEX не сдвигается."
                                } else {
                                    "Новая строка должна быть той же длины и состоять из ASCII-символов."
                                },
                                color = if (fits) Color(0xFF9CDDB3) else Color(0xFFFFB27D),
                                fontSize = 12.sp
                            )
                            Button(
                                onClick = {
                                    saveApk.launch(
                                        sourceName.substringBeforeLast('.', sourceName) + "_VERZU.apk"
                                    )
                                },
                                enabled = !busy && fits && replacement.trim().isNotEmpty() &&
                                    replacement.trim() != chosen.endpoint,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("СОБРАТЬ И СОХРАНИТЬ APK")
                            }
                        }
                    }
                } else {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        "Что умеет 0.1",
                        color = Color.White,
                        fontWeight = FontWeight.Bold
                    )
                    Text("• Ищет URL в classes.dex, classes2.dex, classes3.dex и следующих DEX-файлах.\n• Отмечает DEX, где найден класс Api.\n• Создаёт отдельную подписанную копию APK.",
                        color = Color(0xFFAAA5BA),
                        fontSize = 13.sp,
                        lineHeight = 20.sp
                    )
                }

                Text(
                    "APK обрабатывается на устройстве. Защиту, anti-cheat и DRM приложение не обходит.",
                    color = Color(0xFF777184),
                    fontSize = 11.sp
                )
            }
        }
    }

    private fun queryDisplayName(uri: Uri): String {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (index >= 0) return cursor.getString(index)
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "selected.apk"
    }
}

@Composable
private fun InfoCard(label: String, value: String, modifier: Modifier = Modifier) {
    Card(
        modifier = modifier,
        colors = CardDefaults.cardColors(containerColor = Color(0xFF1A1A26)),
        shape = RoundedCornerShape(12.dp)
    ) {
        Column(Modifier.padding(11.dp)) {
            Text(label, color = Color(0xFFAAA5BA), fontSize = 10.sp)
            Text(value, color = Color.White, fontSize = 17.sp, fontWeight = FontWeight.Bold)
        }
    }
}

private fun copyUriToCache(context: Context, uri: Uri): File {
    val target = File(context.cacheDir, "selected_input.apk")
    context.contentResolver.openInputStream(uri)?.use { input ->
        target.outputStream().use { output -> input.copyTo(output) }
    } ?: throw IOException("Не удалось открыть выбранный APK")
    if (target.length() < 112L) throw IOException("Файл слишком маленький и не похож на APK")
    return target
}
