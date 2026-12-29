//! CLI driver for FIPS 203 interoperability testing and microbenchmarking.

use mlkem_ct::{
    decaps_internal, encaps_internal, keygen_internal, validate_dk, validate_ek, Params,
    ML_KEM_1024, ML_KEM_512, ML_KEM_768,
};
use std::env;
use std::fs;
use std::hint::black_box;
use std::io::{self, BufRead, Write};
use std::time::Instant;

fn parse_param(s: &str) -> Result<Params, String> {
    match s {
        "512" | "ML-KEM-512" => Ok(ML_KEM_512),
        "768" | "ML-KEM-768" => Ok(ML_KEM_768),
        "1024" | "ML-KEM-1024" => Ok(ML_KEM_1024),
        _ => Err(format!("unsupported param {s:?}; use 512, 768, or 1024")),
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    if (clean.len() & 1) != 0 {
        return Err("hex string must have even length".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).ok_or("invalid hex char")?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or("invalid hex char")?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn flag_val(args: &[String], name: &str) -> Result<String, String> {
    let pos = args
        .iter()
        .position(|a| a == name)
        .ok_or_else(|| format!("missing required flag {name}"))?;
    args.get(pos + 1)
        .cloned()
        .ok_or_else(|| format!("flag {name} requires a value"))
}

fn opt_flag_val(args: &[String], name: &str) -> Option<String> {
    let pos = args.iter().position(|a| a == name)?;
    args.get(pos + 1).cloned()
}

fn run_bench(iters: usize, json_out: Option<String>) -> Result<(), String> {
    let d = [0x13u8; 32];
    let z = [0x29u8; 32];
    let m = [0x47u8; 32];
    let mut entries = Vec::new();
    for p in [ML_KEM_512, ML_KEM_768, ML_KEM_1024] {
        let mut ek = vec![0u8; p.ek_bytes];
        let mut dk = vec![0u8; p.dk_bytes];
        let mut ct = vec![0u8; p.ct_bytes];
        let mut ss = [0u8; 32];

        // Warmup
        for _ in 0..10 {
            keygen_internal(p, &d, &z, &mut ek, &mut dk).map_err(|e| format!("{e:?}"))?;
            encaps_internal(p, &ek, &m, &mut ct, &mut ss).map_err(|e| format!("{e:?}"))?;
            decaps_internal(p, &dk, &ct, &mut ss).map_err(|e| format!("{e:?}"))?;
        }

        let t0 = Instant::now();
        for _ in 0..iters {
            keygen_internal(p, black_box(&d), black_box(&z), &mut ek, &mut dk)
                .map_err(|e| format!("{e:?}"))?;
            black_box(&ek);
        }
        let kg_us = t0.elapsed().as_secs_f64() * 1e6 / (iters as f64);

        let t1 = Instant::now();
        for _ in 0..iters {
            encaps_internal(p, black_box(&ek), black_box(&m), &mut ct, &mut ss)
                .map_err(|e| format!("{e:?}"))?;
            black_box(&ss);
        }
        let en_us = t1.elapsed().as_secs_f64() * 1e6 / (iters as f64);

        let t2 = Instant::now();
        for _ in 0..iters {
            decaps_internal(p, black_box(&dk), black_box(&ct), &mut ss)
                .map_err(|e| format!("{e:?}"))?;
            black_box(&ss);
        }
        let de_us = t2.elapsed().as_secs_f64() * 1e6 / (iters as f64);

        println!(
            "{:<12} KeyGen={:>7.1} us ({:>6.0}/s)  Encaps={:>7.1} us ({:>6.0}/s)  Decaps={:>7.1} us ({:>6.0}/s)",
            p.name,
            kg_us,
            1e6 / kg_us,
            en_us,
            1e6 / en_us,
            de_us,
            1e6 / de_us
        );
        entries.push(format!(
            "    {{\"param\": \"{}\", \"iters\": {}, \"keygen_us\": {:.2}, \"encaps_us\": {:.2}, \"decaps_us\": {:.2}, \"keygen_ops_s\": {:.1}, \"encaps_ops_s\": {:.1}, \"decaps_ops_s\": {:.1}}}",
            p.name, iters, kg_us, en_us, de_us, 1e6 / kg_us, 1e6 / en_us, 1e6 / de_us
        ));
    }
    if let Some(path) = json_out {
        let json = format!(
            "{{\n  \"implementation\": \"mlkem-ct (zero-dependency Rust, opt-level=3, LTO=thin)\",\n  \"results\": [\n{}\n  ]\n}}\n",
            entries.join(",\n")
        );
        fs::write(&path, json).map_err(|e| format!("write {path}: {e}"))?;
        eprintln!("wrote {path}");
    }
    Ok(())
}

fn run_acvp() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| format!("stdin read: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        match parts.as_slice() {
            ["KEYGEN", ps, d_hex, z_hex] => {
                let p = parse_param(ps)?;
                let d: [u8; 32] = decode_hex(d_hex)?
                    .try_into()
                    .map_err(|_| "d must be 32 bytes".to_string())?;
                let z: [u8; 32] = decode_hex(z_hex)?
                    .try_into()
                    .map_err(|_| "z must be 32 bytes".to_string())?;
                let mut ek = vec![0u8; p.ek_bytes];
                let mut dk = vec![0u8; p.dk_bytes];
                keygen_internal(p, &d, &z, &mut ek, &mut dk).map_err(|e| format!("{e:?}"))?;
                writeln!(out, "{} {}", encode_hex(&ek), encode_hex(&dk))
                    .map_err(|e| e.to_string())?;
            }
            ["ENCAPS", ps, ek_hex, m_hex] => {
                let p = parse_param(ps)?;
                let ek = decode_hex(ek_hex)?;
                let m: [u8; 32] = decode_hex(m_hex)?
                    .try_into()
                    .map_err(|_| "m must be 32 bytes".to_string())?;
                let mut ct = vec![0u8; p.ct_bytes];
                let mut ss = [0u8; 32];
                encaps_internal(p, &ek, &m, &mut ct, &mut ss).map_err(|e| format!("{e:?}"))?;
                writeln!(out, "{} {}", encode_hex(&ct), encode_hex(&ss))
                    .map_err(|e| e.to_string())?;
            }
            ["DECAP", ps, dk_hex, ct_hex] => {
                let p = parse_param(ps)?;
                let dk = decode_hex(dk_hex)?;
                let ct = decode_hex(ct_hex)?;
                let mut ss = [0u8; 32];
                decaps_internal(p, &dk, &ct, &mut ss).map_err(|e| format!("{e:?}"))?;
                writeln!(out, "{}", encode_hex(&ss)).map_err(|e| e.to_string())?;
            }
            ["CHECK_EK", ps, ek_hex] => {
                let p = parse_param(ps)?;
                let ek = decode_hex(ek_hex)?;
                let res = if validate_ek(p, &ek).is_ok() {
                    "PASS"
                } else {
                    "FAIL"
                };
                writeln!(out, "{res}").map_err(|e| e.to_string())?;
            }
            ["CHECK_DK", ps, dk_hex] => {
                let p = parse_param(ps)?;
                let dk = decode_hex(dk_hex)?;
                let res = if validate_dk(p, &dk).is_ok() {
                    "PASS"
                } else {
                    "FAIL"
                };
                writeln!(out, "{res}").map_err(|e| e.to_string())?;
            }
            _ => return Err(format!("invalid acvp command: {trimmed}")),
        }
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    match cmd {
        "acvp" => run_acvp(),
        "keygen" => {
            let p = parse_param(&flag_val(&args, "--param")?)?;
            let seed = decode_hex(&flag_val(&args, "--seed-hex")?)?;
            if seed.len() != 64 {
                return Err(format!("expected 64-byte seed, got {}", seed.len()));
            }
            let d: [u8; 32] = seed[..32].try_into().unwrap();
            let z: [u8; 32] = seed[32..64].try_into().unwrap();
            let mut ek = vec![0u8; p.ek_bytes];
            let mut dk = vec![0u8; p.dk_bytes];
            keygen_internal(p, &d, &z, &mut ek, &mut dk).map_err(|e| format!("{e:?}"))?;
            fs::write(flag_val(&args, "--ek-out")?, &ek).map_err(|e| e.to_string())?;
            fs::write(flag_val(&args, "--dk-out")?, &dk).map_err(|e| e.to_string())?;
            Ok(())
        }
        "encaps" => {
            let p = parse_param(&flag_val(&args, "--param")?)?;
            let ek = fs::read(flag_val(&args, "--ek-file")?).map_err(|e| e.to_string())?;
            let m_vec = decode_hex(&flag_val(&args, "--m-hex")?)?;
            let m: [u8; 32] = m_vec
                .try_into()
                .map_err(|_| "expected 32-byte m-hex".to_string())?;
            let mut ct = vec![0u8; p.ct_bytes];
            let mut ss = [0u8; 32];
            encaps_internal(p, &ek, &m, &mut ct, &mut ss).map_err(|e| format!("{e:?}"))?;
            fs::write(flag_val(&args, "--ct-out")?, &ct).map_err(|e| e.to_string())?;
            fs::write(flag_val(&args, "--ss-out")?, ss).map_err(|e| e.to_string())?;
            println!("{}", encode_hex(&ss));
            Ok(())
        }
        "decap" => {
            let p = parse_param(&flag_val(&args, "--param")?)?;
            let dk = fs::read(flag_val(&args, "--dk-file")?).map_err(|e| e.to_string())?;
            let ct = fs::read(flag_val(&args, "--ct-file")?).map_err(|e| e.to_string())?;
            let mut ss = [0u8; 32];
            decaps_internal(p, &dk, &ct, &mut ss).map_err(|e| format!("{e:?}"))?;
            if let Some(out) = opt_flag_val(&args, "--ss-out") {
                fs::write(out, ss).map_err(|e| e.to_string())?;
            }
            println!("{}", encode_hex(&ss));
            Ok(())
        }
        "bench" => {
            let iters: usize = opt_flag_val(&args, "--iters")
                .unwrap_or_else(|| "500".to_string())
                .parse()
                .map_err(|_| "invalid --iters".to_string())?;
            run_bench(iters, opt_flag_val(&args, "--json-out"))
        }
        _ => Err("usage: mlkem-cli <acvp|keygen|encaps|decap|bench> [flags]".to_string()),
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
