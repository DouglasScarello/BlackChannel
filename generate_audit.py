import os
from datetime import datetime

# Configurações
PROJECT_ROOT = "."
AUDIT_DIR = "audits"
EXTENSIONS_TO_AUDIT = [".py", ".md", ".gitignore", ".rs", ".toml"]
EXCLUDE_DIRS = [".git", "__pycache__", "identity", "audits", "identity_backup", "target"]

def generate_report():
    if not os.path.exists(AUDIT_DIR):
        os.makedirs(AUDIT_DIR)
        print(f"📁 Created directory: {AUDIT_DIR}")

    # Determinar o próximo ID incremental
    # Procurar por arquivos que começam com um número seguido de "_"
    existing_audits = os.listdir(AUDIT_DIR)
    audit_ids = []
    for f in existing_audits:
        if f.endswith(".md"):
            try:
                # O ID agora está no início: "0_audit_report_..."
                parts = f.split("_")
                audit_ids.append(int(parts[0]))
            except (ValueError, IndexError):
                continue
    
    next_id = max(audit_ids) + 1 if audit_ids else 0

    # Timestamp com milissegundos
    now = datetime.now()
    timestamp = now.strftime("%Y-%m-%d_%H-%M-%S-%f")[:-3] # YYYY-MM-DD_HH-mm-ss-mmm
    report_filename = f"{next_id}_audit_report_{timestamp}.md"
    report_path = os.path.join(AUDIT_DIR, report_filename)

    with open(report_path, "w", encoding="utf-8") as audit_file:
        audit_file.write(f"# 🛡️ BLACK CHANNEL - AUDIT REPORT\n")
        audit_file.write(f"Generated on: {now.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]}\n\n")
        audit_file.write(f"---\n\n")

        for root, dirs, files in os.walk(PROJECT_ROOT):
            # Filtrar diretórios excluídos
            dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS]
            
            for file in sorted(files):
                if any(file.endswith(ext) for ext in EXTENSIONS_TO_AUDIT):
                    file_path = os.path.join(root, file)
                    rel_path = os.path.relpath(file_path, PROJECT_ROOT)
                    
                    print(f"🔍 Auditing: {rel_path}")
                    
                    audit_file.write(f"## 📄 File: `{rel_path}`\n")
                    
                    # Detectar linguagem para bloco de código
                    lang = "python"
                    if file.endswith(".py"): lang = "python"
                    elif file.endswith(".rs"): lang = "rust"
                    elif file.endswith(".toml"): lang = "toml"
                    elif file.endswith(".md"): lang = "markdown"
                    elif file == ".gitignore": lang = "text"
                    
                    audit_file.write(f"```{lang}\n")
                    try:
                        with open(file_path, "r", encoding="utf-8") as f:
                            content = f.read()
                            audit_file.write(content)
                    except Exception as e:
                        audit_file.write(f"Error reading file: {e}")
                    
                    audit_file.write(f"\n```\n\n")
                    audit_file.write(f"---\n\n")

    print(f"\n✅ Audit report generated: {report_path}")
    return report_path

if __name__ == "__main__":
    generate_report()
