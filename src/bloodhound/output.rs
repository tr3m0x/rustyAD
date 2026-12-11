use crate::bloodhound::collector::BhResults;
use crate::bloodhound::types::{BhCollection, BhMeta, BhObject};
use anyhow::Result;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use tracing::info;
use zip::write::{SimpleFileOptions, ZipWriter};

pub fn write_zip(results: &BhResults, output_path: &str) -> Result<()> {
    let path = Path::new(output_path);
    let file = File::create(path)?;
    let writer = BufWriter::new(file);
    let mut zip = ZipWriter::new(writer);
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    let now = chrono::Local::now().format("%Y%m%d%H%M%S").to_string();

    write_collection(&mut zip, &options, &format!("{}_{}_users.json", &now, "rustyad"), "users", &results.users)?;
    write_collection(&mut zip, &options, &format!("{}_{}_computers.json", &now, "rustyad"), "computers", &results.computers)?;
    write_collection(&mut zip, &options, &format!("{}_{}_groups.json", &now, "rustyad"), "groups", &results.groups)?;
    write_collection(&mut zip, &options, &format!("{}_{}_ous.json", &now, "rustyad"), "ous", &results.ous)?;
    write_collection(&mut zip, &options, &format!("{}_{}_gpos.json", &now, "rustyad"), "gpos", &results.gpos)?;
    write_collection(&mut zip, &options, &format!("{}_{}_domains.json", &now, "rustyad"), "domains", &results.domains)?;
    write_collection(&mut zip, &options, &format!("{}_{}_containers.json", &now, "rustyad"), "containers", &results.containers)?;
    if !results.sites.is_empty() {
        write_collection(&mut zip, &options, &format!("{}_{}_sites.json", &now, "rustyad"), "sites", &results.sites)?;
    }
    if !results.siteservers.is_empty() {
        write_collection(&mut zip, &options, &format!("{}_{}_siteservers.json", &now, "rustyad"), "siteservers", &results.siteservers)?;
    }
    // ADCS
    if !results.cert_templates.is_empty() {
        write_collection(&mut zip, &options, &format!("{}_{}_certtemplates.json", &now, "rustyad"), "certtemplates", &results.cert_templates)?;
    }
    if !results.enterprise_cas.is_empty() {
        write_collection(&mut zip, &options, &format!("{}_{}_enterprisecas.json", &now, "rustyad"), "enterprisecas", &results.enterprise_cas)?;
    }
    if !results.root_cas.is_empty() {
        write_collection(&mut zip, &options, &format!("{}_{}_rootcas.json", &now, "rustyad"), "rootcas", &results.root_cas)?;
    }
    if !results.aia_cas.is_empty() {
        write_collection(&mut zip, &options, &format!("{}_{}_aiacas.json", &now, "rustyad"), "aiacas", &results.aia_cas)?;
    }
    if !results.ntauth_stores.is_empty() {
        write_collection(&mut zip, &options, &format!("{}_{}_ntauthstores.json", &now, "rustyad"), "ntauthstores", &results.ntauth_stores)?;
    }
    if !results.issuance_policies.is_empty() {
        write_collection(&mut zip, &options, &format!("{}_{}_issuancepolicies.json", &now, "rustyad"), "issuancepolicies", &results.issuance_policies)?;
    }

    zip.finish()?;
    info!("BloodHound ZIP written to {}", output_path);
    Ok(())
}

fn write_collection(
    zip: &mut ZipWriter<BufWriter<File>>,
    options: &SimpleFileOptions,
    filename: &str,
    collection_type: &str,
    objects: &[BhObject],
) -> Result<()> {
    let collection = BhCollection {
        data: objects.to_vec(),
        meta: BhMeta::new(collection_type, objects.len() as i32),
    };

    zip.start_file(filename, *options)?;
    let json = serde_json::to_string(&collection)?;
    zip.write_all(json.as_bytes())?;
    Ok(())
}

pub fn write_json_dir(results: &BhResults, output_dir: &str) -> Result<()> {
    std::fs::create_dir_all(output_dir)?;
    let now = chrono::Local::now().format("%Y%m%d%H%M%S").to_string();

    write_json_file(output_dir, &format!("{}_{}_users.json", &now, "rustyad"), "users", &results.users)?;
    write_json_file(output_dir, &format!("{}_{}_computers.json", &now, "rustyad"), "computers", &results.computers)?;
    write_json_file(output_dir, &format!("{}_{}_groups.json", &now, "rustyad"), "groups", &results.groups)?;
    write_json_file(output_dir, &format!("{}_{}_ous.json", &now, "rustyad"), "ous", &results.ous)?;
    write_json_file(output_dir, &format!("{}_{}_gpos.json", &now, "rustyad"), "gpos", &results.gpos)?;
    write_json_file(output_dir, &format!("{}_{}_domains.json", &now, "rustyad"), "domains", &results.domains)?;
    write_json_file(output_dir, &format!("{}_{}_containers.json", &now, "rustyad"), "containers", &results.containers)?;
    if !results.sites.is_empty() {
        write_json_file(output_dir, &format!("{}_{}_sites.json", &now, "rustyad"), "sites", &results.sites)?;
    }
    if !results.siteservers.is_empty() {
        write_json_file(output_dir, &format!("{}_{}_siteservers.json", &now, "rustyad"), "siteservers", &results.siteservers)?;
    }

    info!("BloodHound JSON files written to {}/", output_dir);
    Ok(())
}

fn write_json_file(
    dir: &str,
    filename: &str,
    collection_type: &str,
    objects: &[BhObject],
) -> Result<()> {
    let collection = BhCollection {
        data: objects.to_vec(),
        meta: BhMeta::new(collection_type, objects.len() as i32),
    };

    let path = Path::new(dir).join(filename);
    let file = File::create(&path)?;
    let writer = BufWriter::new(file);
    serde_json::to_writer(writer, &collection)?;
    Ok(())
}
