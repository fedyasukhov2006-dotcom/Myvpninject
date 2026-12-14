#![windows_subsystem = "windows"]
use base64::{engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD}, Engine};
use eframe::egui;
use serde_json::{json, Value};
use std::{collections::HashMap, fs, os::windows::process::CommandExt, path::PathBuf,
          process::{Child, Command}, time::{Duration, Instant},
          net::{TcpStream, ToSocketAddrs}, sync::mpsc::{channel, Receiver}};
use url::Url;

const PORT: u16 = 2080;
const NO_WINDOW: u32 = 0x0800_0000;

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(h: *const u8, opt: u32, buf: *const u8, len: u32) -> i32;
}

fn dir() -> PathBuf { std::env::current_exe().unwrap().parent().unwrap().into() }

fn b64(s: &str) -> Option<String> {
    let s: String = s.chars().filter(|c| !c.is_whitespace() && *c != '=').collect();
    let v = STANDARD_NO_PAD.decode(&s).or_else(|_| URL_SAFE_NO_PAD.decode(&s)).ok()?;
    String::from_utf8(v).ok()
}

fn dec(s: &str) -> String { percent_encoding::percent_decode_str(s).decode_utf8_lossy().into() }

fn transport(kind: &str, path: &str, host: &str, service: &str) -> Result<Option<Value>, String> {
    Ok(match kind {
        "" | "tcp" | "raw" => None,
        "ws" => Some(if host.is_empty() { json!({"type":"ws","path":path}) }
                     else { json!({"type":"ws","path":path,"headers":{"Host":host}}) }),
        "grpc" => Some(json!({"type":"grpc","service_name":service})),
        "httpupgrade" => Some(json!({"type":"httpupgrade","path":path,"host":host})),
        other => return Err(format!("Транспорт «{other}» не поддерживается")),
    })
}

// Ссылка -> outbound для sing-box
fn parse(link: &str) -> Result<Value, String> {
    let bad = || "Не удалось разобрать ссылку".to_string();
    if link.starts_with('{') {
        let v: Value = serde_json::from_str(link).map_err(|_| bad())?;
        return if v["type"].is_string() { Ok(v) } else { Err(bad()) };
    }
    if let Some(body) = link.strip_prefix("vmess://") {
        let j: Value = serde_json::from_str(&b64(body).ok_or_else(bad)?).map_err(|_| bad())?;
        let g = |k: &str| j[k].as_str().map(String::from).unwrap_or_else(|| j[k].to_string().replace("null", ""));
        let mut o = json!({"type":"vmess","server":g("add"),"server_port":g("port").parse::<u16>().map_err(|_| bad())?,
            "uuid":g("id"),"alter_id":g("aid").parse::<u16>().unwrap_or(0),"security":"auto"});
        if g("tls") == "tls" {
            let sni = if g("sni").is_empty() { g("add") } else { g("sni") };
            o["tls"] = json!({"enabled":true,"server_name":sni});
        }
        if let Some(t) = transport(&g("net"), &g("path"), &g("host"), &g("path"))? { o["transport"] = t; }
        return Ok(o);
    }
    if let Some(body) = link.strip_prefix("ss://") {
        let body = body.split('#').next().unwrap();
        let full = match body.split_once('@') {
            Some((u, rest)) => format!("{}@{rest}", b64(&dec(u)).unwrap_or_else(|| dec(u))),
            None => b64(body).ok_or_else(bad)?,
        };
        let (user, addr) = full.rsplit_once('@').ok_or_else(bad)?;
        let (method, pass) = user.split_once(':').ok_or_else(bad)?;
        let a = Url::parse(&format!("x://{addr}")).map_err(|_| bad())?;
        return Ok(json!({"type":"shadowsocks","server":a.host_str().ok_or_else(bad)?,
            "server_port":a.port().ok_or_else(bad)?,"method":method,"password":pass}));
    }
    let u = Url::parse(link).map_err(|_| bad())?;
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let g = |k: &str| q.get(k).cloned().unwrap_or_default();
    let host = u.host_str().ok_or_else(bad)?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = u.port().unwrap_or(443);
    let sni = if g("sni").is_empty() { host.clone() } else { g("sni") };
    let mut tls = json!({"enabled":true,"server_name":sni,"insecure":g("insecure") == "1"});
    if !g("fp").is_empty() { tls["utls"] = json!({"enabled":true,"fingerprint":g("fp")}); }
    if g("security") == "reality" {
        tls["reality"] = json!({"enabled":true,"public_key":g("pbk"),"short_id":g("sid")});
        if g("fp").is_empty() { tls["utls"] = json!({"enabled":true,"fingerprint":"chrome"}); }
    }
    let mut o = json!({"server":host,"server_port":port});
    match u.scheme() {
        "vless" => {
            o["type"] = json!("vless");
            o["uuid"] = json!(u.username());
            if !g("flow").is_empty() { o["flow"] = json!(g("flow")); }
            if g("security") == "tls" || g("security") == "reality" { o["tls"] = tls; }
        }
        "trojan" => { o["type"] = json!("trojan"); o["password"] = json!(dec(u.username())); o["tls"] = tls; }
        "hysteria2" | "hy2" => {
            o["type"] = json!("hysteria2");
            let pw = match u.password() { Some(p) => format!("{}:{}", dec(u.username()), dec(p)), None => dec(u.username()) };
            o["password"] = json!(pw);
            if !g("obfs").is_empty() { o["obfs"] = json!({"type":g("obfs"),"password":g("obfs-password")}); }
            o["tls"] = tls;
        }
        "tuic" => {
            o["type"] = json!("tuic");
            o["uuid"] = json!(dec(u.username()));
            o["password"] = json!(dec(u.password().unwrap_or("")));
            if !g("congestion_control").is_empty() { o["congestion_control"] = json!(g("congestion_control")); }
            if !g("alpn").is_empty() { tls["alpn"] = json!(g("alpn").split(',').collect::<Vec<_>>()); }
            o["tls"] = tls;
        }
        "anytls" => { o["type"] = json!("anytls"); o["password"] = json!(dec(u.username())); o["tls"] = tls; }
        "socks" | "socks5" | "http-proxy" => {
            o["type"] = json!(if u.scheme() == "http-proxy" { "http" } else { "socks" });
            if !u.username().is_empty() {
                o["username"] = json!(dec(u.username()));
                o["password"] = json!(dec(u.password().unwrap_or("")));
            }
        }
        _ => return Err("Неизвестный тип ссылки".into()),
    }
    if let Some(t) = transport(&g("type"), &g("path"), &g("host"), &g("serviceName"))? { o["transport"] = t; }
    Ok(o)
}

fn wireguard(text: &str) -> Option<String> {
    let m: HashMap<String, String> = text.lines().filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string())).collect();
    let (host, port) = m.get("endpoint")?.rsplit_once(':')?;
    let addr: Vec<String> = m.get("address")?.split(',')
        .map(|a| { let a = a.trim(); if a.contains('/') { a.into() } else { format!("{a}/32") } }).collect();
    let mut peer = json!({"address":host.trim_matches(|c| c == '[' || c == ']'),"port":port.parse::<u16>().ok()?,
        "public_key":m.get("publickey")?,"allowed_ips":["0.0.0.0/0","::/0"]});
    if let Some(k) = m.get("presharedkey") { peer["pre_shared_key"] = json!(k); }
    Some(json!({"type":"wireguard","address":addr,"private_key":m.get("privatekey")?,"peers":[peer]}).to_string())
}

fn ping(link: &str) -> Option<u128> {
    let o = parse(link).ok()?;
    if matches!(o["type"].as_str()?, "hysteria" | "hysteria2" | "tuic" | "wireguard") { return None; }
    let addr = (o["server"].as_str()?, o["server_port"].as_u64()? as u16).to_socket_addrs().ok()?.next()?;
    let t = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_secs(3)).ok()?;
    Some(t.elapsed().as_millis())
}

fn name(s: &str) -> String {
    if let Some((_, n)) = s.split_once('#').filter(|_| !s.starts_with('{')) { return dec(n); }
    let o = parse(s).unwrap_or_default();
    format!("{} {}", o["type"].as_str().unwrap_or("?"),
        o["server"].as_str().or(o["peers"][0]["address"].as_str()).unwrap_or(""))
}

fn set_proxy(on: bool) {
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let reg = |name: &str, kind: &str, val: &str| {
        let _ = Command::new("reg").args(["add", key, "/v", name, "/t", kind, "/d", val, "/f"])
            .creation_flags(NO_WINDOW).status();
    };
    if on {
        reg("ProxyServer", "REG_SZ", &format!("127.0.0.1:{PORT}"));
        reg("ProxyOverride", "REG_SZ", "localhost;127.*;192.168.*;<local>");
    }
    reg("ProxyEnable", "REG_DWORD", if on { "1" } else { "0" });
    // сообщаем Windows, что настройки изменились
    unsafe {
        InternetSetOptionW(std::ptr::null(), 39, std::ptr::null(), 0);
        InternetSetOptionW(std::ptr::null(), 37, std::ptr::null(), 0);
    }
}

#[derive(Default)]
struct App { input: String, servers: Vec<String>, selected: usize, core: Option<Child>, status: String,
    tun: bool, bypass_ru: bool, auto: bool, sub: String, search: String, traffic: String,
    pings: HashMap<String, Option<u128>>, rx: Option<Receiver<(String, Option<u128>)>> }

impl App {
    fn add(&mut self) {
        let mut text = self.input.trim().to_string();
        if text.starts_with("http") {
            self.sub = text.clone();
            self.save_settings();
            match ureq::get(&text).timeout(Duration::from_secs(10)).call().map(|r| r.into_string()) {
                Ok(Ok(body)) => text = b64(&body).unwrap_or(body),
                _ => { self.status = "Не удалось загрузить подписку".into(); return; }
            }
        }
        let mut n = 0;
        let lines: Vec<String> = if text.contains("[Interface]") {
            wireguard(&text).into_iter().collect()
        } else if let Ok(v) = serde_json::from_str::<Value>(&text) {
            vec![v.to_string()]
        } else {
            text.lines().flat_map(|l| l.split_whitespace()).map(String::from).collect()
        };
        for line in &lines {
            let line = line.as_str();
            if parse(line).is_ok() && !self.servers.iter().any(|s| s == line) {
                self.servers.push(line.into());
                n += 1;
            }
        }
        self.status = format!("Добавлено серверов: {n}");
        if n > 0 { self.input.clear(); }
        self.save_servers();
    }
    fn save_servers(&self) { let _ = fs::write(dir().join("servers.txt"), self.servers.join("\n")); }
    fn save_settings(&self) {
        let j = json!({"tun":self.tun,"bypass_ru":self.bypass_ru,"auto":self.auto,"sub":self.sub,"selected":self.selected});
        let _ = fs::write(dir().join("settings.json"), j.to_string());
    }
    fn ping_all(&mut self) {
        let (tx, rx) = channel();
        for s in self.servers.clone() {
            let tx = tx.clone();
            std::thread::spawn(move || { let r = ping(&s); let _ = tx.send((s, r)); });
        }
        self.pings.clear();
        self.rx = Some(rx);
    }
    fn best(&mut self) {
        if let Some(i) = (0..self.servers.len()).filter(|i| matches!(self.pings.get(&self.servers[*i]), Some(Some(_))))
            .min_by_key(|i| self.pings[&self.servers[*i]]) { self.selected = i; }
    }
    fn connect(&mut self) -> Result<(), String> {
        let link = self.servers.get(self.selected).ok_or("Сначала добавьте сервер")?;
        let mut server = parse(link)?;
        server["tag"] = json!("proxy");
        let wg = server["type"] == "wireguard";
        let mut inbounds = vec![json!({"type":"mixed","listen":"127.0.0.1","listen_port":PORT})];
        if self.tun {
            inbounds.push(json!({"type":"tun","address":["172.19.0.1/30"],"auto_route":true,"strict_route":true}));
        }
        let mut rules = vec![json!({"action":"sniff"}), json!({"protocol":"dns","action":"hijack-dns"}),
            json!({"ip_is_private":true,"outbound":"direct"})];
        if self.bypass_ru { rules.push(json!({"domain_suffix":[".ru",".su",".xn--p1ai"],"outbound":"direct"})); }
        let mut outbounds = vec![json!({"type":"direct","tag":"direct"})];
        let mut endpoints = vec![];
        if wg { endpoints.push(server) } else { outbounds.push(server) }
        let cfg = json!({
            "log":{"level":"info","output":"singbox.log","timestamp":true},
            "dns":{"servers":[{"type":"local","tag":"local"},
                {"type":"https","tag":"remote","server":"1.1.1.1","detour":"proxy"}],"final":"remote"},
            "inbounds":inbounds, "outbounds":outbounds, "endpoints":endpoints,
            "route":{"rules":rules,"final":"proxy","auto_detect_interface":true,"default_domain_resolver":"local"},
            "experimental":{"clash_api":{"external_controller":"127.0.0.1:9095"}}
        });
        let _ = fs::remove_file(dir().join("singbox.log"));
        fs::write(dir().join("config.json"), cfg.to_string()).map_err(|e| e.to_string())?;
        let mut child = Command::new(dir().join("sing-box.exe")).args(["run", "-c", "config.json"])
            .current_dir(dir()).creation_flags(NO_WINDOW).spawn()
            .map_err(|e| format!("Не запустился sing-box.exe: {e}"))?;
        std::thread::sleep(Duration::from_millis(700));
        if let Ok(Some(_)) = child.try_wait() { return Err(if self.tun { "Ошибка. Для режима «весь трафик» запустите от администратора" }
            else { "Ошибка запуска, смотрите журнал" }.into()); }
        self.core = Some(child);
        set_proxy(true);
        Ok(())
    }
    fn disconnect(&mut self) {
        if let Some(mut c) = self.core.take() {
            set_proxy(false);
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for App { fn drop(&mut self) { self.disconnect(); } }

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        if self.core.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(Some(_)))) {
            self.disconnect();
            self.status = "Соединение прервано, смотрите singbox.log".into();
        }
        ctx.request_repaint_after(Duration::from_millis(700));
        if let Some(rx) = &self.rx { while let Ok((k, v)) = rx.try_recv() { self.pings.insert(k, v); } }
        self.traffic.clear();
        if self.core.is_some() {
            let r = ureq::get("http://127.0.0.1:9095/connections").timeout(Duration::from_millis(200)).call();
            if let Some(j) = r.ok().and_then(|r| r.into_string().ok()).and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
                let mb = |k: &str| j[k].as_u64().unwrap_or(0) as f64 / 1048576.0;
                self.traffic = format!("↓ {:.1} МБ   ↑ {:.1} МБ", mb("downloadTotal"), mb("uploadTotal"));
            }
        }
        egui::CentralPanel::default().show(ctx, |ui| {
            let on = self.core.is_some();
            ui.vertical_centered(|ui| {
                ui.add_space(10.0);
                let label = if on { "ОТКЛЮЧИТЬ" } else { "ПОДКЛЮЧИТЬ" };
                let color = if on { egui::Color32::from_rgb(30, 140, 80) } else { egui::Color32::from_gray(70) };
                let btn = egui::Button::new(egui::RichText::new(label).size(22.0).color(egui::Color32::WHITE))
                    .fill(color).min_size(egui::vec2(220.0, 70.0)).rounding(35.0);
                if ui.add(btn).clicked() {
                    if on { self.disconnect(); self.status = "Отключено".into(); }
                    else { self.status = match self.connect() { Ok(_) => "Подключено".into(), Err(e) => e }; }
                }
                ui.label(&self.status);
                ui.label(&self.traffic);
            });
            ui.add_enabled_ui(!on, |ui| {
                let a = ui.checkbox(&mut self.tun, "Весь трафик (TUN, нужен администратор)").changed();
                let b = ui.checkbox(&mut self.bypass_ru, "Сайты .ru напрямую").changed();
                let c = ui.checkbox(&mut self.auto, "Подключаться при запуске").changed();
                if a || b || c { self.save_settings(); }
            });
            ui.separator();
            ui.label("Ссылка, подписка, конфиг WireGuard или JSON:");
            ui.add(egui::TextEdit::multiline(&mut self.input).desired_rows(2).desired_width(f32::INFINITY));
            ui.horizontal(|ui| {
                if ui.button("Добавить").clicked() { self.add(); }
                if ui.add_enabled(!on && !self.servers.is_empty(), egui::Button::new("Удалить выбранный")).clicked() {
                    self.servers.remove(self.selected);
                    self.selected = 0;
                    self.save_servers();
                }
            });
            ui.horizontal_wrapped(|ui| {
                if ui.button("Пинг всех").clicked() { self.ping_all(); }
                if ui.add_enabled(!on, egui::Button::new("Выбрать лучший")).clicked() { self.best(); }
                if ui.add_enabled(!self.sub.is_empty(), egui::Button::new("Обновить подписку")).clicked() {
                    self.input = self.sub.clone();
                    self.add();
                }
                if ui.button("Копировать ссылку").clicked() {
                    if let Some(s) = self.servers.get(self.selected) { ui.output_mut(|o| o.copied_text = s.clone()); }
                }
                if ui.button("Журнал").clicked() { let _ = Command::new("notepad").arg(dir().join("singbox.log")).spawn(); }
                if ui.add_enabled(!on, egui::Button::new("Сбросить прокси")).clicked() { set_proxy(false); }
            });
            ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Поиск сервера"));
            ui.separator();
            egui::ScrollArea::vertical().show(ui, |ui| {
                for (i, s) in self.servers.iter().enumerate() {
                    let mut name = name(s);
                    if !name.to_lowercase().contains(&self.search.to_lowercase()) { continue; }
                    match self.pings.get(s) {
                        Some(Some(ms)) => name += &format!("  —  {ms} мс"),
                        Some(None) => name += "  —  нет пинга",
                        None => {}
                    }
                    if ui.add_enabled(!on, egui::SelectableLabel::new(self.selected == i, name)).clicked() {
                        self.selected = i;
                        self.save_settings();
                    }
                }
            });
        });
    }
}

fn main() -> eframe::Result {
    let servers = fs::read_to_string(dir().join("servers.txt")).unwrap_or_default()
        .lines().map(String::from).collect();
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([420.0, 680.0]),
        ..Default::default()
    };
    let j: Value = serde_json::from_str(&fs::read_to_string(dir().join("settings.json")).unwrap_or_default()).unwrap_or_default();
    let flag = |k: &str| j[k].as_bool().unwrap_or(false);
    let mut app = App::default();
    app.servers = servers;
    app.tun = flag("tun");
    app.bypass_ru = flag("bypass_ru");
    app.auto = flag("auto");
    app.sub = j["sub"].as_str().unwrap_or("").into();
    app.selected = j["selected"].as_u64().unwrap_or(0) as usize;
    eframe::run_native("MyVPN", opts, Box::new(move |_| {
        if app.auto { app.status = match app.connect() { Ok(_) => "Подключено".into(), Err(e) => e }; }
        Ok(Box::new(app))
    }))
}
