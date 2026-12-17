//! Автоматическая проверка подписей на e-trust.gosuslugi.ru.
//!
//! Открывает страницу проверки в Microsoft Edge (или Chrome) с отдельным
//! временным профилем и через Chrome DevTools Protocol подставляет документ
//! и файл подписи в форму, затем нажимает «Проверить». Пользователь видит
//! уже готовый результат проверки на сайте.

use base64::Engine;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const ETRUST_CHECK_URL: &str =
    "https://e-trust.gosuslugi.ru/check/sign?checkType=detached";


/// Находит установленный браузер: сначала Edge (есть в Windows 10/11),
/// затем Chrome.
fn find_browser() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(custom) = std::env::var("PROSTO_PODPIS_ETRUST_BROWSER") {
        let custom = custom.trim();
        if !custom.is_empty() {
            candidates.push(PathBuf::from(custom));
        }
    }
    let program_files = std::env::var_os("ProgramFiles").map(PathBuf::from);
    let program_files_x86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);

    let mut push = |base: &Option<PathBuf>, rel: &[&str]| {
        if let Some(base) = base {
            let mut path = base.clone();
            for part in rel {
                path.push(part);
            }
            candidates.push(path);
        }
    };

    // Edge
    push(
        &program_files_x86,
        &["Microsoft", "Edge", "Application", "msedge.exe"],
    );
    push(
        &program_files,
        &["Microsoft", "Edge", "Application", "msedge.exe"],
    );
    push(
        &local_app_data,
        &["Microsoft", "Edge", "Application", "msedge.exe"],
    );
    // Chrome
    push(
        &program_files,
        &["Google", "Chrome", "Application", "chrome.exe"],
    );
    push(
        &program_files_x86,
        &["Google", "Chrome", "Application", "chrome.exe"],
    );
    push(
        &local_app_data,
        &["Google", "Chrome", "Application", "chrome.exe"],
    );

    candidates.into_iter().find(|path| path.is_file())
}

fn free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(listener);
    Ok(port)
}

fn profile_dir() -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "prosto-podpis-etrust-{}-{}",
        std::process::id(),
        stamp
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn spawn_browser(
    browser: &Path,
    port: u16,
    profile: &Path,
    urls: &[String],
) -> Result<(), String> {
    let mut command = Command::new(browser);
    command
        .arg(format!("--remote-debugging-port={}", port))
        .arg("--remote-allow-origins=*")
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--window-size=1280,1000")
        .arg("--new-window");
    for url in urls {
        command.arg(url);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("не удалось запустить браузер: {}", e))
}

// --- HTTP к локальному DevTools --------------------------------------------

fn decode_chunked(mut rest: &[u8]) -> Option<String> {
    let mut out = Vec::new();
    loop {
        let pos = find_bytes(rest, b"\r\n")?;
        let size_line = String::from_utf8_lossy(&rest[..pos]);
        let size = usize::from_str_radix(size_line.trim(), 16).ok()?;
        rest = &rest[pos + 2..];
        if size == 0 {
            return Some(String::from_utf8_lossy(&out).to_string());
        }
        if rest.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

fn http_get(port: u16, path: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        path, port
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    let header_end = loop {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("соединение с браузером закрыто".to_string());
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_bytes(&raw, b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 1024 * 1024 {
            return Err("слишком большой заголовок ответа браузера".to_string());
        }
    };

    let header = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let status_line = header.lines().next().unwrap_or_default();
    if !status_line.contains(" 200") {
        return Err(format!("ошибка HTTP: {}", status_line));
    }
    let lower = header.to_ascii_lowercase();
    let content_length = lower.lines().find_map(|line| {
        line.strip_prefix("content-length:")
            .and_then(|value| value.trim().parse::<usize>().ok())
    });
    if let Some(len) = content_length {
        while raw.len() - header_end < len {
            let mut chunk = [0u8; 4096];
            let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        let end = (header_end + len).min(raw.len());
        return Ok(String::from_utf8_lossy(&raw[header_end..end]).to_string());
    }
    if lower.contains("transfer-encoding: chunked") {
        loop {
            if let Some(body) = decode_chunked(&raw[header_end..]) {
                return Ok(body);
            }
            let mut chunk = [0u8; 4096];
            let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        return decode_chunked(&raw[header_end..])
            .ok_or_else(|| "не удалось разобрать ответ браузера".to_string());
    }

    // Нет Content-Length и не chunked — читаем до закрытия/таймаута.
    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
    loop {
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    Ok(String::from_utf8_lossy(&raw[header_end..]).to_string())
}

/// Простое извлечение строкового/скалярного поля из плоского JSON.
fn json_field_raw(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let idx = text.find(&needle)?;
    let rest = &text[idx + needle.len()..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = stripped.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('/') => out.push('/'),
                    Some('u') => {
                        let hex: String = chars.by_ref().take(4).collect();
                        if let Ok(code) = u32::from_str_radix(&hex, 16) {
                            if let Some(c) = char::from_u32(code) {
                                out.push(c);
                            }
                        }
                    }
                    Some(other) => out.push(other),
                    None => break,
                },
                '"' => break,
                other => out.push(other),
            }
        }
        Some(out)
    } else {
        let end = rest
            .find(|c| c == ',' || c == '}' || c == '\n' || c == '\r')
            .unwrap_or(rest.len());
        Some(rest[..end].trim().to_string())
    }
}

fn json_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Clone)]
struct PageTarget {
    index: usize,
    ws_url: String,
}

fn parse_page_targets(list: &str) -> Vec<PageTarget> {
    let mut out = Vec::new();
    for chunk in list.split('{').skip(1) {
        let Some(obj) = chunk.split('}').next() else {
            continue;
        };
        let typ = json_field_raw(obj, "type").unwrap_or_default();
        let url = json_field_raw(obj, "url").unwrap_or_default();
        let ws = json_field_raw(obj, "webSocketDebuggerUrl").unwrap_or_default();
        if typ != "page" || ws.is_empty() || !url.contains("e-trust.gosuslugi.ru/check/sign") {
            continue;
        }
        let marker = "#prosto-podpis-";
        let index = url
            .find(marker)
            .and_then(|pos| {
                let digits: String = url[pos + marker.len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                digits.parse::<usize>().ok()
            })
            .unwrap_or(out.len());
        out.push(PageTarget { index, ws_url: ws });
    }
    out.sort_by_key(|target| target.index);
    out
}

fn wait_page_targets(
    port: u16,
    count: usize,
    timeout: Duration,
) -> Result<Vec<PageTarget>, String> {
    let start = Instant::now();
    loop {
        if let Ok(list) = http_get(port, "/json/list") {
            let targets = parse_page_targets(&list);
            // Все нужные вкладки должны быть видны (индексы 0..count).
            let mut have = vec![false; count];
            for target in &targets {
                if target.index < count {
                    have[target.index] = true;
                }
            }
            if have.into_iter().all(|v| v) {
                return Ok(targets);
            }
        }
        if start.elapsed() > timeout {
            return Err(
                "браузер не открыл страницу проверки (возможно, удалённая отладка запрещена политикой)"
                    .to_string(),
            );
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

// --- Минимальный WebSocket-клиент для CDP -----------------------------------

struct Ws {
    stream: TcpStream,
    buffered: Vec<u8>,
    next_id: u32,
}

impl Ws {
    fn connect(port: u16, ws_url: &str) -> Result<Self, String> {
        let path = ws_url
            .find("ws://")
            .map(|pos| &ws_url[pos + 5..])
            .and_then(|rest| rest.find('/').map(|slash| &rest[slash..]))
            .ok_or_else(|| "некорректный адрес отладки браузера".to_string())?;
        let mut stream =
            TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let key = base64::engine::general_purpose::STANDARD.encode(random_bytes(16));
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            path, port, key
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        let header_end;
        loop {
            let mut chunk = [0u8; 4096];
            let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("браузер закрыл соединение отладки".to_string());
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
            if buf.len() > 64 * 1024 {
                return Err("слишком большой ответ рукопожатия браузера".to_string());
            }
        }
        let header = String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
        if !header.starts_with("http/1.1 101") {
            return Err("браузер не разрешил подключение к отладке".to_string());
        }
        let buffered = buf[header_end..].to_vec();
        Ok(Self {
            stream,
            buffered,
            next_id: 1,
        })
    }

    fn read_exact(&mut self, len: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(len);
        if !self.buffered.is_empty() {
            let take = len.min(self.buffered.len());
            out.extend_from_slice(&self.buffered[..take]);
            self.buffered.drain(..take);
        }
        while out.len() < len {
            let mut chunk = vec![0u8; len - out.len()];
            let n = self.stream.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("соединение с браузером закрыто".to_string());
            }
            out.extend_from_slice(&chunk[..n]);
        }
        Ok(out)
    }

    fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | opcode);
        let mask = random_bytes(4);
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | len as u8);
        } else if len <= 0xFFFF {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[i % 4]);
        }
        self.stream
            .write_all(&frame)
            .map_err(|e| e.to_string())
    }

    fn recv_message(&mut self) -> Result<String, String> {
        let mut message = Vec::new();
        loop {
            let head = self.read_exact(2)?;
            let fin = head[0] & 0x80 != 0;
            let opcode = head[0] & 0x0F;
            let masked = head[1] & 0x80 != 0;
            let mut len = (head[1] & 0x7F) as usize;
            if len == 126 {
                let b = self.read_exact(2)?;
                len = u16::from_be_bytes([b[0], b[1]]) as usize;
            } else if len == 127 {
                let b = self.read_exact(8)?;
                len = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
                    as usize;
            }
            if len > 128 * 1024 * 1024 {
                return Err("слишком большое сообщение от браузера".to_string());
            }
            let mask = if masked {
                Some(self.read_exact(4)?)
            } else {
                None
            };
            let mut payload = self.read_exact(len)?;
            if let Some(mask) = mask {
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[i % 4];
                }
            }
            match opcode {
                0x9 => {
                    // ping → pong
                    self.send_frame(0xA, &payload)?;
                }
                0xA => {}
                0x8 => return Err("браузер закрыл соединение отладки".to_string()),
                0x1 | 0x2 | 0x0 => {
                    message.extend_from_slice(&payload);
                    if fin {
                        return Ok(String::from_utf8_lossy(&message).to_string());
                    }
                }
                _ => {}
            }
        }
    }

    fn command(&mut self, method: &str, params_json: &str) -> Result<String, String> {
        let id = self.next_id;
        self.next_id += 1;
        let message = format!(
            "{{\"id\":{},\"method\":{},\"params\":{}}}",
            id,
            json_quote(method),
            params_json
        );
        self.send_frame(0x1, message.as_bytes())?;
        loop {
            let response = self.recv_message()?;
            let trimmed = response.trim_start();
            if !trimmed.starts_with('{') {
                continue;
            }
            let Some(rest) = trimmed.strip_prefix("{\"id\":") else {
                continue;
            };
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.parse::<u32>().ok() != Some(id) {
                continue;
            }
            if trimmed.contains("\"error\":") {
                let msg = json_field_raw(trimmed, "message")
                    .unwrap_or_else(|| "ошибка CDP".to_string());
                return Err(format!("{}: {}", method, msg));
            }
            return Ok(response);
        }
    }

    fn evaluate(&mut self, expression: &str, return_by_value: bool) -> Result<String, String> {
        let params = format!(
            "{{\"expression\":{},\"returnByValue\":{},\"awaitPromise\":true}}",
            json_quote(expression),
            if return_by_value { "true" } else { "false" }
        );
        let response = self.command("Runtime.evaluate", &params)?;
        if response.contains("\"exceptionDetails\"") {
            return Err("ошибка выполнения JavaScript на странице".to_string());
        }
        Ok(response)
    }

    fn eval_number(&mut self, expression: &str) -> Result<i64, String> {
        let response = self.evaluate(expression, true)?;
        let value = json_field_raw(&response, "value").unwrap_or_default();
        value
            .parse::<f64>()
            .map(|v| v as i64)
            .map_err(|_| format!("неожиданный ответ страницы: {}", value))
    }

    fn eval_object_id(&mut self, expression: &str) -> Result<String, String> {
        let response = self.evaluate(expression, false)?;
        json_field_raw(&response, "objectId")
            .ok_or_else(|| "не найден элемент формы на странице".to_string())
    }

    fn set_file(&mut self, object_id: &str, path: &Path) -> Result<(), String> {
        let params = format!(
            "{{\"files\":[{}],\"objectId\":{}}}",
            json_quote(&path.to_string_lossy()),
            json_quote(object_id)
        );
        self.command("DOM.setFileInputFiles", &params).map(|_| ())
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut state = (nanos as u64) ^ ((std::process::id() as u64) << 32) ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push((state & 0xFF) as u8);
    }
    out
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn wait_for_js(ws: &mut Ws, expression: &str, timeout: Duration) -> Result<i64, String> {
    let start = Instant::now();
    loop {
        if let Ok(value) = ws.eval_number(expression) {
            if value != 0 {
                return Ok(value);
            }
        }
        if start.elapsed() > timeout {
            return Ok(0);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn automate_page(ws: &mut Ws, doc: &Path, sig: &Path) -> Result<(), String> {
    let ready_expr = r#"(() => {
        const inputs = [...document.querySelectorAll('input[type=file]')];
        const docInput = inputs.find(i => i.accept === '');
        const sigInput = inputs.find(i => i.accept && i.accept.includes('.sig'));
        const btn = [...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'Проверить');
        return docInput && sigInput && btn ? 1 : 0;
    })()"#;
    if wait_for_js(ws, ready_expr, Duration::from_secs(25))? == 0 {
        return Err("страница e-trust не загрузилась".to_string());
    }

    let doc_object = ws.eval_object_id(
        r#"[...document.querySelectorAll('input[type=file]')].find(i => i.accept === '')"#,
    )?;
    let sig_object = ws.eval_object_id(
        r#"[...document.querySelectorAll('input[type=file]')].find(i => i.accept && i.accept.includes('.sig'))"#,
    )?;

    ws.set_file(&doc_object, doc)?;
    std::thread::sleep(Duration::from_millis(450));
    ws.set_file(&sig_object, sig)?;
    std::thread::sleep(Duration::from_millis(900));

    let enabled_expr = r#"(() => {
        const btn = [...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'Проверить');
        return btn && !btn.disabled ? 1 : 0;
    })()"#;
    if wait_for_js(ws, enabled_expr, Duration::from_secs(10))? == 0 {
        return Err("кнопка «Проверить» не активировалась (файлы не приняты формой)".to_string());
    }

    let click_expr = r#"(() => {
        const btn = [...document.querySelectorAll('button')].find(b => b.textContent.trim() === 'Проверить');
        if (!btn) return 0;
        btn.click();
        return 1;
    })()"#;
    if ws.eval_number(click_expr)? != 1 {
        return Err("не найдена кнопка «Проверить»".to_string());
    }

    let result_expr = r#"(() => {
        const text = document.body.innerText || '';
        if (text.includes('Отчет о проверке') || text.includes('Подпись ДЕЙСТВИТЕЛЬНА') || text.includes('Подпись НЕДЕЙСТВИТЕЛЬНА')) return 1;
        if (text.includes('Получена ошибка')) return 2;
        return 0;
    })()"#;
    let mut result = 0;
    for _ in 0..120 {
        std::thread::sleep(Duration::from_millis(200));
        result = ws.eval_number(result_expr).unwrap_or(0);
        if result != 0 {
            break;
        }
    }
    match result {
        0 => Err("страница не показала результат проверки (таймаут)".to_string()),
        2 => Err("сайт вернул ошибку проверки".to_string()),
        _ => Ok(()),
    }
}

/// Открывает e-trust в браузере, загружает пары «документ + подпись» и
/// запускает проверку на сайте. Возвращает текст для строки состояния.
pub fn open_and_check(pairs: &[(PathBuf, PathBuf)]) -> Result<String, String> {
    if pairs.is_empty() {
        return Err("нет сопаренных документов и подписей".to_string());
    }
    let browser = find_browser()
        .ok_or_else(|| "не найден Microsoft Edge или Google Chrome".to_string())?;
    let port = free_port()?;
    let profile = profile_dir();
    let urls: Vec<String> = (0..pairs.len())
        .map(|i| format!("{}#prosto-podpis-{}", ETRUST_CHECK_URL, i))
        .collect();
    if let Err(e) = spawn_browser(&browser, port, &profile, &urls) {
        return Err(e);
    }

    let targets = match wait_page_targets(port, pairs.len(), Duration::from_secs(25)) {
        Ok(t) => {
            t
        }
        Err(e) => {
            return Err(e);
        }
    };

    let mut ok = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for (index, (doc, sig)) in pairs.iter().enumerate() {
        let doc_name = doc
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let timeout = Instant::now() + Duration::from_secs(40);
        let target = loop {
            if let Some(found) = targets.iter().find(|t| t.index == index) {
                break Some(found.clone());
            }
            if Instant::now() > timeout {
                break None;
            }
            std::thread::sleep(Duration::from_millis(150));
            // Вкладка могла появиться чуть позже — перечитываем список.
            if let Ok(list) = http_get(port, "/json/list") {
                let fresh = parse_page_targets(&list);
                if let Some(found) = fresh.into_iter().find(|t| t.index == index) {
                    break Some(found);
                }
            }
        };
        let Some(target) = target else {
            errors.push(format!("{}: вкладка не открылась", doc_name));
            continue;
        };
        let outcome = Ws::connect(port, &target.ws_url)
            .and_then(|mut ws| automate_page(&mut ws, doc, sig));
        match outcome {
            Ok(()) => {
                ok += 1;
            }
            Err(error) => {
                errors.push(format!("{}: {}", doc_name, error));
            }
        }
    }

    if ok == 0 {
        return Err(errors
            .into_iter()
            .next()
            .unwrap_or_else(|| "проверка на сайте не выполнена".to_string()));
    }
    let mut text = format!("Проверка на e-trust.gosuslugi.ru запущена · пар: {}", ok);
    if !errors.is_empty() {
        text.push_str(&format!(" · ошибок: {}", errors.len()));
    }
    Ok(text)
}
