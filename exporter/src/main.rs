use risc0_zkvm::sha::Digest;
use std::fs;
use std::io::Write;

fn main() {
    fs::create_dir_all("./artifacts").unwrap();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open("./artifacts/guest_info.json")
        .unwrap();

    let image_id_bytes: [u8; 32] = Digest::from(methods::ZK_ERC20_JOINSPLIT_ID)
        .as_bytes()
        .try_into()
        .unwrap();

    let image_json = format!(
        r#"
{{
     "image_elf": "0x{}",
     "image_id": "0x{}"
}}
      "#,
        hex::encode(methods::ZK_ERC20_JOINSPLIT_ELF),
        hex::encode(image_id_bytes)
    );

    file.write_all(image_json.as_bytes()).unwrap();
}
