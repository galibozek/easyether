#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

//! EasyEther: share a physical Ethernet adapter with another computer over the network,
//! at layer 2, like plugging the remote machine into the same switch.

mod gui;
mod instance;
mod l2;
mod log;
mod logo;
mod proto;
mod secure;
mod settings;
mod tunnel;

use std::sync::Arc;

const USAGE: &str = concat!(
    "EasyEther ",
    env!("CARGO_PKG_VERSION"),
    " - peer-to-peer Ethernet (L2) sharing

Usage:
  easyether                                  start the GUI
  easyether --cli list                       list shareable adapters
  easyether --cli server <adapter> [port] [--insecure]
                                             share an adapter (prints the password)
  easyether --cli client <host> [port] (--password <8 chars> | --insecure) [--ip <addr>/<prefix>]
                                             the password can come from EASYETHER_PASSWORD instead,
                                             which keeps it out of the process list

Reverse (the client shares its adapter and the server uses it; the server still waits,
e.g. it has the public address and the sharing computer is behind NAT):
  easyether --cli server --reverse [port] [--insecure] [--ip <addr>/<prefix>]
                                             wait for a client to share (prints the password)
  easyether --cli client <host> [port] --share <adapter> (--password <8 chars> | --insecure)

  --insecure: plain TCP without encryption or password (must be used on both sides)
  easyether --install-drivers                Windows: install the SeLow and virtual adapter drivers
  easyether --uninstall-drivers              Windows: remove them again

  --link-log (with the GUI or --cli): log the link's state every 30 s, for tracing slowdowns
"
);

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(i) = args.iter().position(|a| a == "--link-log") {
        args.remove(i);
        tunnel::LINK_LOG.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    if args.is_empty() {
        return run_gui();
    }
    #[cfg(target_os = "linux")]
    if args[0] == l2::PRIVILEGED_HELPER_ARG {
        std::process::exit(l2::run_privileged_helper());
    }
    let console = console::attach();
    let code = match args[0].as_str() {
        "--cli" => cli(&args[1..]),
        "--install-drivers" => drivers(true),
        "--uninstall-drivers" => drivers(false),
        _ => {
            eprint!("{USAGE}");
            2
        }
    };
    console.finish();
    std::process::exit(code);
}

/// The Windows release build is a GUI program without a console. Command-line modes attach to
/// the parent console (cmd / .bat), or open their own window when started elevated by UAC
/// (which gives the process no parent console) and keep it open until Enter is pressed.
mod console {
    pub struct Console {
        #[cfg(windows)]
        own_window: bool,
    }

    #[cfg(windows)]
    pub fn attach() -> Console {
        use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AllocConsole, AttachConsole};
        // SAFETY: plain Win32 call without pointers.
        let attached = unsafe { AttachConsole(ATTACH_PARENT_PROCESS) } != 0;
        // SAFETY: plain Win32 call without pointers.
        let own_window = !attached && unsafe { AllocConsole() } != 0;
        Console { own_window }
    }

    #[cfg(not(windows))]
    pub fn attach() -> Console {
        Console {}
    }

    impl Console {
        pub fn finish(self) {
            #[cfg(windows)]
            if self.own_window {
                println!("\nPress Enter to close.");
                let _ = std::io::stdin().read_line(&mut String::new());
            }
        }
    }
}

fn run_gui() {
    // One GUI at a time (the CLI modes are not restricted).
    let _lock = match instance::acquire() {
        Ok(Some(lock)) => Some(lock),
        Ok(None) => return instance::already_running(),
        Err(e) => {
            eprintln!("EasyEther: cannot check for another instance: {e}");
            None
        }
    };
    let mut viewport = eframe::egui::ViewportBuilder::default()
        .with_title("EasyEther")
        .with_inner_size([760.0, 556.0])
        .with_min_inner_size([760.0, 556.0]);
    if let Some(rgba) = logo::rgba(256) {
        viewport = viewport.with_icon(Arc::new(eframe::egui::IconData {
            rgba: rgba.to_vec(),
            width: 256,
            height: 256,
        }));
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    std::panic::set_hook(Box::new(|info| {
        report_fatal(&format!("EasyEther stopped on an internal error.\n\n{info}"))
    }));
    if let Err(e) = eframe::run_native("EasyEther", options, Box::new(|cc| Ok(Box::new(gui::App::new(cc))))) {
        use eframe::Error::{Glutin, NoGlutinConfigs, OpenGL};
        let mut message = format!("EasyEther could not open its window.\n\n{e}");
        if matches!(e, Glutin(_) | NoGlutinConfigs(..) | OpenGL(_)) {
            message.push_str(
                "\n\nThe window needs OpenGL 2.0 or newer. Check that the graphics card's driver is installed.",
            );
        }
        report_fatal(&message);
        std::process::exit(1);
    }
}

/// Says why the GUI stopped. The Windows release build has no console, so stderr goes nowhere
/// there and the message is shown in a message box as well.
fn report_fatal(message: &str) {
    eprintln!("{message}");
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
        let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
        let (text, title) = (wide(message), wide("EasyEther"));
        // SAFETY: both strings are NUL-terminated and outlive the call; no owner window.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONERROR,
            )
        };
    }
}

/// Set by Ctrl-C / SIGTERM / console close so the CLI can stop gracefully (the peer then gets
/// Close instead of a dropped connection). A second signal forces an immediate exit.
static INTERRUPTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Set when the worker has finished (console-close on Windows waits for it).
static STOPPED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn install_interrupt_handler() {
    use std::sync::atomic::Ordering::SeqCst;
    #[cfg(unix)]
    {
        extern "C" fn on_signal(_: libc::c_int) {
            if INTERRUPTED.swap(true, SeqCst) {
                // Second Ctrl-C while still shutting down: give up waiting (async-signal-safe).
                // SAFETY: _exit only terminates the process.
                unsafe { libc::_exit(130) };
            }
        }
        // SAFETY: the handler only touches an atomic (or exits).
        unsafe {
            for sig in [libc::SIGINT, libc::SIGTERM] {
                if libc::signal(sig, on_signal as *const () as libc::sighandler_t) == libc::SIG_ERR {
                    eprintln!(
                        "warning: cannot install handler for signal {sig}: {}",
                        std::io::Error::last_os_error()
                    );
                }
            }
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::{
            CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT, SetConsoleCtrlHandler,
        };
        unsafe extern "system" fn on_ctrl(event: u32) -> windows_sys::core::BOOL {
            if INTERRUPTED.swap(true, SeqCst) {
                std::process::exit(130);
            }
            // Windows kills the process as soon as this returns for close/logoff/shutdown,
            // so wait here (bounded) for the graceful stop to finish.
            if matches!(event, CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT) {
                for _ in 0..30 {
                    if STOPPED.load(SeqCst) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
            1
        }
        // SAFETY: registering a handler that only touches atomics and sleeps.
        unsafe { SetConsoleCtrlHandler(Some(on_ctrl), 1) };
    }
}

/// Prints worker events to the terminal until the worker exits; Ctrl-C stops it gracefully.
fn print_events(rx: std::sync::mpsc::Receiver<log::Event>, handle: &tunnel::TunnelHandle) {
    use std::sync::atomic::Ordering::SeqCst;
    install_interrupt_handler();
    let mut stopping = false;
    loop {
        if !stopping && INTERRUPTED.load(SeqCst) {
            println!("-- Stopping... (press Ctrl-C again to force)");
            handle.stop();
            stopping = true;
        }
        match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok(log::Event::Log(l)) => println!("{l}"),
            Ok(log::Event::Status(s)) => println!("-- {s}"),
            Ok(log::Event::Traffic { .. }) => {}
            // Exit once the worker is done and everything it sent was printed.
            Err(_) if handle.is_finished() => break,
            Err(_) => {}
        }
    }
    STOPPED.store(true, SeqCst);
}

fn cli(args: &[String]) -> i32 {
    let (logger, rx) = log::Logger::new(None);
    match args.first().map(String::as_str) {
        Some("list") => match l2::list_adapters() {
            Ok(list) => {
                for a in list {
                    println!("{:<40} {}  {}", a.id, a.name, a.detail);
                }
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        Some(role @ ("server" | "client")) if args.len() >= 2 => {
            // The server waits, the client connects. Who shares: server <adapter> | --reverse
            // (uses the client's adapter); client <host> [--share <adapter>].
            let mut port = settings::DEFAULT_PORT;
            let mut password = String::new();
            let mut secure = true;
            let mut static_ipv4 = None;
            // The adapter this side shares; `None` = the virtual adapter. `server --reverse`
            // shares nothing; `--reverse` anywhere after an adapter would be silently ignored
            // (and that adapter shared), so it is refused.
            let reverse = role == "server" && args[1..].iter().any(|a| a == "--reverse");
            if reverse && args[1] != "--reverse" {
                eprintln!("server --reverse uses the client's adapter; do not name an adapter with it");
                return 2;
            }
            let mut share = (role == "server" && !reverse).then(|| args[1].clone());
            if share.as_deref().is_some_and(|a| a.starts_with("--")) {
                eprintln!("server expects an adapter first (see --cli list), or --reverse");
                return 2;
            }
            if role == "client" && args[1].starts_with("--") {
                eprintln!("client expects the server's address first");
                return 2;
            }
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--insecure" => secure = false,
                    "--reverse" if role == "server" => {}
                    "--share" if role == "client" => {
                        share = args.get(i + 1).filter(|a| !a.starts_with("--")).cloned();
                        if share.is_none() {
                            eprintln!("--share expects an adapter (see --cli list)");
                            return 2;
                        }
                        i += 1;
                    }
                    "--password" if role == "client" => {
                        password = args.get(i + 1).cloned().unwrap_or_default();
                        i += 1;
                    }
                    "--ip" => {
                        let v = args.get(i + 1).cloned().unwrap_or_default();
                        let parsed = v
                            .split_once('/')
                            .and_then(|(a, p)| Some((a.parse().ok()?, p.parse().ok()?)));
                        if parsed.is_none() {
                            eprintln!("--ip expects <addr>/<prefix>, e.g. 169.254.1.20/16");
                            return 2;
                        }
                        static_ipv4 = parsed;
                        i += 1;
                    }
                    p => match p.parse() {
                        Ok(p) => port = p,
                        Err(_) => {
                            eprint!("{USAGE}");
                            return 2;
                        }
                    },
                }
                i += 1;
            }
            if share.is_some() && static_ipv4.is_some() {
                eprintln!("--ip sets the virtual adapter's address; it does not apply when sharing an adapter");
                return 2;
            }
            let device = match share {
                Some(adapter) => tunnel::Device::Share {
                    id: adapter.clone(),
                    name: adapter,
                },
                None => tunnel::Device::Virtual {
                    mac: settings::Settings::load().client_mac(),
                    static_ipv4,
                },
            };
            // The environment variable is only looked at in Secure mode; `--insecure` has no
            // password at all.
            let env_password = std::env::var("EASYETHER_PASSWORD").ok().filter(|_| secure);
            let handle = match (role == "client").then(|| args[1].clone()) {
                Some(host) => {
                    // Arguments show in the process list (ps, /proc/<pid>/cmdline) to every
                    // local user; the variable does not.
                    if password.is_empty() {
                        password = env_password.unwrap_or_default();
                    }
                    if secure && secure::normalize_password(&password).len() != secure::PASSWORD_LEN {
                        eprintln!(
                            "--password <8 chars> (as shown by the server; or EASYETHER_PASSWORD) or --insecure is required"
                        );
                        return 2;
                    }
                    let cfg = tunnel::ClientConfig {
                        host,
                        port,
                        secure,
                        password,
                        device,
                    };
                    tunnel::start_client(cfg, logger)
                }
                None => {
                    let password = match env_password {
                        Some(p) => secure::normalize_password(&p),
                        None => secure::generate_password(),
                    };
                    // An empty one would be Secure mode in name only: anyone could connect.
                    if secure && password.is_empty() {
                        eprintln!(
                            "EASYETHER_PASSWORD is empty: set a password, unset it to have one generated, or use --insecure"
                        );
                        return 2;
                    }
                    if secure {
                        println!("Password: {}", secure::display_password(&password));
                    }
                    let cfg = tunnel::ServerConfig {
                        device,
                        port,
                        secure,
                        password,
                    };
                    tunnel::start_server(cfg, logger)
                }
            };
            print_events(rx, &handle);
            0
        }
        _ => {
            eprint!("{USAGE}");
            2
        }
    }
}

/// `--install-drivers` / `--uninstall-drivers`.
#[cfg(windows)]
fn drivers(install: bool) -> i32 {
    use l2::windows::install;
    let (logger, rx) = log::Logger::new(None);
    println!(
        "{} SoftEther drivers...",
        if install { "Installing" } else { "Uninstalling" }
    );
    let result = if install {
        install::install_all(&logger)
    } else {
        install::uninstall_all(&logger)
    };
    for ev in rx.try_iter() {
        if let log::Event::Log(l) = ev {
            println!("{}", l.message);
        }
    }
    match result {
        Ok(()) => 0,
        Err(e) => {
            println!("Failed: {e}");
            1
        }
    }
}

#[cfg(not(windows))]
fn drivers(_install: bool) -> i32 {
    eprintln!("Driver installation is only needed on Windows.");
    0
}
