package com.verzu.hacklab

import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.zip.ZipFile

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme(
                primary = Color(0xFFB69CFF),
                background = Color(0xFF101018),
                surface = Color(0xFF1B1A27)
            )) {
                LabScreen()
            }
        }
    }

    @Composable
    private fun LabScreen() {
        val scope = rememberCoroutineScope()
        var busy by remember { mutableStateOf(false) }
        var report by remember { mutableStateOf("Выбери APK. Анализ выполняется локально на телефоне.") }
        var fileName by remember { mutableStateOf("APK не выбран") }
        val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
            if (uri != null) scope.launch {
                busy = true
                report = "Копирование и анализ APK…"
                try {
                    val result = withContext(Dispatchers.IO) {
                        val file = File(cacheDir, "hacklab_input.apk")
                        contentResolver.openInputStream(uri)?.use { input ->
                            file.outputStream().use { output -> input.copyTo(output) }
                        } ?: error("Не удалось открыть файл")
                        fileName = uri.lastPathSegment?.substringAfterLast('/') ?: "selected.apk"
                        analyze(file)
                    }
                    report = result
                } catch (e: Exception) {
                    report = "Ошибка анализа: ${e.message}"
                } finally { busy = false }
            }
        }

        Surface(Modifier.fillMaxSize(), color = Color(0xFF101018)) {
            Column(
                Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text("VERZU HACK LAB", color = Color(0xFFE9E2FF), fontSize = 25.sp, fontWeight = FontWeight.Black)
                Text("АВТОМАТИЧЕСКИЙ АНАЛИЗ APK", color = Color(0xFFAAA5BA), fontSize = 12.sp)
                Button(onClick = { picker.launch(arrayOf("application/vnd.android.package-archive", "*/*")) },
                    enabled = !busy, modifier = Modifier.fillMaxWidth()) {
                    Text(if (busy) "АНАЛИЗ…" else "ВЫБРАТЬ APK И ПРОАНАЛИЗИРОВАТЬ")
                }
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(fileName, color = Color.White, fontWeight = FontWeight.Bold)
                        Text(report, color = Color(0xFFE0DCEC), fontSize = 12.sp, lineHeight = 18.sp)
                    }
                }
                Text("Проверяются DEX, native-библиотеки, assets, конфиги, IP:port, URL, servers.json и маркеры API. Это статический анализ, не проверка безопасности сервера и не обход защиты.",
                    color = Color(0xFF8F899F), fontSize = 11.sp)
            }
        }
    }

    private fun analyze(apk: File): String {
        val lines = mutableListOf<String>()
        var dexCount = 0
        var soCount = 0
        var bpcCount = 0
        var xmlCount = 0
        val endpoints = linkedSetOf<String>()
        val urls = linkedSetOf<String>()
        val configFiles = mutableListOf<String>()
        val apiDex = mutableListOf<String>()
        val flags = linkedSetOf<String>()
        val endpointRegex = Regex("""(?:\\b(?:[0-9]{1,3}\\.){3}[0-9]{1,3}:[0-9]{1,5}\\b)""")
        val urlRegex = Regex("""https?://[^\\s"'<>\\u0000]{5,240}""", RegexOption.IGNORE_CASE)
        val markerMap = mapOf(
            "root detection" to "su",
            "emulator detection" to "generic",
            "certificate pinning marker" to "CertificatePinner",
            "debug flag marker" to "android:debuggable",
            "integrity marker" to "IntegrityManager"
        )

        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                val name = entry.name
                if (entry.isDirectory) continue
                if (name.matches(Regex(""".*classes[0-9]*\\.dex"""))) dexCount++
                if (name.endsWith(".so", true)) soCount++
                if (name.endsWith(".bpc", true)) bpcCount++
                if (name.endsWith(".xml", true)) xmlCount++
                if (name.endsWith("servers.json", true) || name.endsWith(".json", true) ||
                    name.endsWith(".properties", true) || name.endsWith(".ini", true)) {
                    configFiles.add(name)
                }
                val scan = name.endsWith(".dex", true) || name.endsWith(".so", true) ||
                    name.endsWith(".json", true) || name.endsWith(".xml", true) ||
                    name.endsWith(".txt", true) || name.endsWith(".ini", true) ||
                    name.endsWith(".properties", true)
                if (!scan || entry.size > 20L * 1024L * 1024L) continue
                val bytes = zip.getInputStream(entry).use { it.readBytes() }
                val text = bytes.toString(Charsets.ISO_8859_1)
                endpointRegex.findAll(text).forEach { endpoints.add(it.value) }
                urlRegex.findAll(text).forEach { urls.add(it.value.trimEnd(',', ')', ']', '}')) }
                if (text.contains("com/blackhub/bronline/launcher/network/Api")) apiDex.add(name)
                markerMap.forEach { (label, marker) -> if (text.contains(marker, true)) flags.add(label) }
            }
        }
        lines += "Файл: ${apk.name}"
        lines += "Размер: ${apk.length() / 1024} KB"
        lines += "Состав: DEX=$dexCount · SO=$soCount · BPC=$bpcCount · XML=$xmlCount"
        lines += ""
        lines += "НАЙДЕННЫЕ IP:PORT (${endpoints.size}):"
        lines += if (endpoints.isEmpty()) "— нет" else endpoints.take(100).joinToString("\\n")
        lines += ""
        lines += "URL (${urls.size}):"
        lines += if (urls.isEmpty()) "— нет" else urls.take(100).joinToString("\\n")
        lines += ""
        lines += "API-КЛАСС:"
        lines += if (apiDex.isEmpty()) "— маркер не найден" else apiDex.joinToString("\\n")
        lines += ""
        lines += "КОНФИГИ:"
        lines += if (configFiles.isEmpty()) "— нет" else configFiles.take(80).joinToString("\\n")
        lines += ""
        lines += "МАРКЕРЫ ДЛЯ РУЧНОЙ ПРОВЕРКИ:"
        lines += if (flags.isEmpty()) "— нет" else flags.joinToString(", ")
        lines += ""
        lines += "Примечание: совпадения — только индикаторы для ручной проверки, не доказательство уязвимости."
        return lines.joinToString("\\n")
    }
}
