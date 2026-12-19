use base64::Engine;
use cat_token::{Decoder, Es256Algorithm, MoqtAction};
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    #[serde(rename = "publicKeyPem")]
    public_key_pem: String,
    issuer: String,
    audience: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    token: String,
    checks: Vec<Check>,
}

#[derive(Deserialize)]
struct Check {
    action: u8,
    namespace: Vec<String>,
    track: Option<String>,
    allowed: bool,
}

fn action(n: u8) -> MoqtAction {
    match n {
        0 => MoqtAction::ClientSetup,
        1 => MoqtAction::ServerSetup,
        2 => MoqtAction::PublishNamespace,
        3 => MoqtAction::SubscribeNamespace,
        4 => MoqtAction::Subscribe,
        5 => MoqtAction::RequestUpdate,
        6 => MoqtAction::Publish,
        7 => MoqtAction::Fetch,
        8 => MoqtAction::TrackStatus,
        _ => panic!("unknown action {n}"),
    }
}

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "tokens.json".to_string());
    let fixture: Fixture =
        serde_json::from_str(&std::fs::read_to_string(path).expect("read fixture")).expect("parse fixture");
    let verifier = Es256Algorithm::from_public_key_pem(&fixture.public_key_pem).expect("public key");

    let mut failures = 0;
    for case in &fixture.cases {
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&case.token)
            .expect("base64url");
        let verified = match Decoder::with_algorithm(&verifier).decode(&bytes) {
            Ok(verified) => verified,
            Err(error) => {
                println!("FAIL {}: decode: {error:?}", case.name);
                failures += 1;
                continue;
            }
        };
        let token = verified.claims();
        if token.core.iss.as_deref() != Some(fixture.issuer.as_str()) {
            println!("FAIL {}: iss {:?}", case.name, token.core.iss);
            failures += 1;
        }
        if !token.core.aud.as_ref().is_some_and(|aud| aud.contains(&fixture.audience)) {
            println!("FAIL {}: aud {:?}", case.name, token.core.aud);
            failures += 1;
        }
        if token.core.exp.is_none() {
            println!("FAIL {}: no exp", case.name);
            failures += 1;
        }
        let scopes = token.moqt.moqt.as_ref().expect("moqt claim");
        for check in &case.checks {
            let act = action(check.action);
            let namespace: Vec<Vec<u8>> = check.namespace.iter().map(|f| f.as_bytes().to_vec()).collect();
            let allowed = scopes.iter().any(|scope| {
                scope.allows_action(&act)
                    && scope.matches_namespace(&namespace)
                    && check.track.as_ref().is_none_or(|t| scope.matches_track(t.as_bytes()))
            });
            if allowed != check.allowed {
                println!(
                    "FAIL {}: action {} on {:?} / {:?}: expected {}, got {}",
                    case.name, check.action, check.namespace, check.track, check.allowed, allowed
                );
                failures += 1;
            }
        }
        println!("ok   {}", case.name);
    }
    if failures > 0 {
        eprintln!("{failures} interop failure(s)");
        std::process::exit(1);
    }
    println!("all tokens verified by cat-token");
}
