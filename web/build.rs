//! Derive the editable shape from server DTOs without linking the server into WASM.
use std::{env, fs, path::PathBuf};
use syn::{GenericArgument, Item, PathArguments, Type};

fn kind(ty: &Type) -> (&str, bool) {
    let Type::Path(path) = ty else {
        return ("Json", true);
    };
    let last = path.path.segments.last().unwrap();
    match last.ident.to_string().as_str() {
        "Option" => {
            let PathArguments::AngleBracketed(args) = &last.arguments else {
                unreachable!()
            };
            let GenericArgument::Type(inner) = &args.args[0] else {
                unreachable!()
            };
            (kind(inner).0, false)
        }
        "String" | "DateTime" | "NaiveDate" => ("Text", true),
        "bool" => ("Toggle", true),
        "i32" | "i64" | "u32" | "u64" | "f64" => ("Number", true),
        _ => ("Json", true),
    }
}
fn main() {
    let models = PathBuf::from("../crates/casdog/src/models");
    println!("cargo:rerun-if-changed={}", models.display());
    let mut arms = Vec::new();
    let mut allowed = Vec::new();
    for path in fs::read_dir(models)
        .unwrap()
        .map(|p| p.unwrap().path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "rs"))
    {
        for item in syn::parse_file(&fs::read_to_string(path).unwrap())
            .unwrap()
            .items
        {
            let Item::Struct(model) = item else { continue };
            let name = model.ident.to_string();
            let Some(name) = name.strip_suffix("Request") else {
                continue;
            };
            let create = name.starts_with("Create");
            let Some(name) = name
                .strip_prefix("Create")
                .or_else(|| name.strip_prefix("Update"))
            else {
                continue;
            };
            let slug = name
                .to_lowercase()
                .replace("casbin", "")
                .replace("certificate", "cert")
                + "s";
            let mut fields = Vec::new();
            let mut names = Vec::new();
            for f in model.fields {
                let mut key = f.ident.unwrap().to_string();
                for attr in f.attrs.iter().filter(|a| a.path().is_ident("serde")) {
                    let args=attr.parse_args_with(syn::punctuated::Punctuated::<syn::Meta,syn::Token![,]>::parse_terminated).unwrap();
                    for arg in args {
                        if let syn::Meta::NameValue(n) = arg
                            && n.path.is_ident("rename")
                            && let syn::Expr::Lit(l) = n.value
                            && let syn::Lit::Str(s) = l.lit
                        {
                            key = s.value();
                        }
                    }
                }
                if matches!(
                    (slug.as_str(), key.as_str()),
                    ("users", "is_admin") | ("invitations", "is_regexp")
                ) {
                    continue;
                }
                names.push(format!("{key:?}"));
                let mut label = key.replace('_', " ");
                label[..1].make_ascii_uppercase();
                let (kind, required) = kind(&f.ty);
                fields.push(format!(
                    "field({key:?},{label:?},FieldKind::{kind},{required})"
                ));
            }
            if create {
                arms.push(format!("{slug:?}=>vec![{}],", fields.join(",")));
            }
            allowed.push(format!("({slug:?},{create})=>&[{}],", names.join(",")));
        }
    }
    arms.sort();
    allowed.sort();
    let output=format!("fn request_fields(slug:&str)->Vec<FieldDef>{{match slug{{{} _=>Vec::new()}}}}
    fn writable(slug:&str,create:bool)->&'static [&'static str]{{match (slug,create){{{} _=>&[]}}}}",arms.join("\n"),allowed.join("\n"));
    fs::write(
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("request_fields.rs"),
        output,
    )
    .unwrap();
}
