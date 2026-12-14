# paths_parser_rs

![Rust](https://img.shields.io/badge/Rust-2024-161616?style=flat-square&logo=rust&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011-161616?style=flat-square)
![Architecture](https://img.shields.io/badge/Architecture-x64-161616?style=flat-square)

**paths_parser_rs** — высокопроизводительная утилита для анализа файловых путей, содержимого файлов и истории изменений файловой системы Windows.

Программа извлекает и нормализует пути из текстовых дампов, сопоставляет их с данными файловой системы и предоставляет подробную информацию о каждом обнаруженном объекте.

Интеграция с **USN Journal** позволяет восстанавливать предыдущие имена и расположения файлов, отслеживать удаления, перемещения и перезаписи. Встроенный **Replacement Scanner** анализирует последовательности событий и выявляет признаки подмены файлов.

Поддерживается проверка цифровых подписей, анализ PE-структур, обнаружение несоответствий расширений, определение признаков упаковки, вычисление энтропии и SHA-256, извлечение строк, анализ BAM, ADS и сканирование по пользовательским правилам YARA-X.

## Build

Для сборки потребуются [Rust](https://rustup.rs/) и [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) с компонентами C++ и Windows SDK.

**Release** — оптимизированная сборка для использования.

```powershell
cargo build --release --locked
```

**Debug** — сборка для разработки и отладки.

```powershell
cargo build --locked
```

Расположение исполняемого файла зависит от выбранного режима сборки.

| Build | Output |
|:------|:-------|
| Release | `target/release/paths_parser_rs.exe` |
| Debug | `target/debug/paths_parser_rs.exe` |

> [!NOTE]
> Для работы с USN Journal необходимы права администратора и файловая система NTFS.

---

<p align="center">
  <sub>Rust · egui · Rayon · YARA-X · Windows API</sub>
</p>
