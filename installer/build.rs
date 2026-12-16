use std::io::Write;

/// Упаковывает файлы из payload/ в один сжатый архив (payload.zip),
/// который встраивается в установщик. Так установщик остаётся компактным,
/// хотя внутри лежит простая версия с Mesa (около 62 МБ DLL).
fn bundle_payload() {
    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
    let zip_path = std::path::Path::new(&out_dir).join("payload.zip");
    let files = [
        ("Podpis.exe", "Podpis.exe"),
        ("Podpis-cli.exe", "Podpis-cli.exe"),
        ("manual.pdf", "manual.pdf"),
        ("Podpis-Simple.exe", "Podpis-Simple.exe"),
        ("opengl32.dll", "opengl32.dll"),
        ("libgallium_wgl.dll", "libgallium_wgl.dll"),
    ];

    let file = std::fs::File::create(&zip_path).expect("не удалось создать payload.zip");
    let mut zip = zip::ZipWriter::new(file);
    let options = zip::write::FileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .compression_level(Some(9));

    for (disk_name, archive_name) in files {
        let path = std::path::Path::new("payload").join(disk_name);
        println!("cargo:rerun-if-changed={}", path.display());
        let bytes = std::fs::read(&path).unwrap_or_else(|e| {
            panic!(
                "нет файла {}: {} (запустите package.ps1 — он подготовит payload)",
                path.display(),
                e
            )
        });
        zip.start_file(archive_name, options)
            .expect("не удалось добавить файл в payload.zip");
        zip.write_all(&bytes)
            .expect("не удалось записать файл в payload.zip");
    }
    zip.finish().expect("не удалось завершить payload.zip");
}

fn main() {
    bundle_payload();
    println!("cargo:rerun-if-changed=build.rs");

    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/setup.ico");
        res.set_manifest_file("app.manifest");
        res.set("FileDescription", "Просто Подпись — установка");
        res.set("ProductName", "Просто Подпись");
        res.set("CompanyName", "Просто Подпись");
        res.set("LegalCopyright", "Просто Подпись");
        let _ = res.compile();
    }
}
