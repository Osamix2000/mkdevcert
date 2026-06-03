#!/bin/bash

set -u
set -o pipefail

SCRIPT_NAME="$(basename "$0")"
VERSION="1.0.0"
DEFAULT_OUT_DIR="./.ssl"
DEFAULT_DAYS="1000000"
DEFAULT_CA_DAYS="1000000"
MAX_SAFE_DAYS="1000000"
DEFAULT_KEY_ALGO="rsa"

print_help() {
	cat <<USAGE
【開発用自己CA証明書作成スクリプト v${VERSION}】
使い方:
	${SCRIPT_NAME} --init <設定ファイル名>
	${SCRIPT_NAME} --build <設定ファイル名> [オプション]
	${SCRIPT_NAME} --rebuild <設定ファイル名> [オプション]
	${SCRIPT_NAME} --help

説明:
	--init              : 設定ファイルの雛形を作成します
	--build             : 設定ファイルを読み込み、CA / key / CSR / fullchain CRT を新規作成します
	--rebuild           : 既存のCAとサーバー秘密鍵を再利用し、サーバー証明書 / fullchain CRT を作り直します
	--with-server-crt   : サーバー証明書単体も出力します
	--no-installer      : CAインストール/削除スクリプトを生成しません
	--rotate-key        : 既存のサーバー秘密鍵を再利用せず、新規作成します
	--rotate-ca         : 既存のCAを再利用せず、新規作成します
	--algo <値>         : 鍵アルゴリズムを指定します。値: rsa / ed25519 / auto
	--help              : このヘルプを表示します

補足:
	* --init example のように拡張子無しで指定した場合は example.conf として作成します
	* 出力先のデフォルトは ./.ssl/<CNから推定したドメイン>/ です
	* 例: CN=*.example.com または CN=develop.example.com の場合、出力先は ./.ssl/example.com/ になります
	* DOMAIN_DIR を設定した場合は、CNからの自動推定より DOMAIN_DIR を優先します
	* 通常は既存のCAとサーバー秘密鍵を再利用し、サーバー証明書とfullchainを作り直します
	* nginxのssl_certificateには <NAME>.crt を指定してください
	* クライアント端末へ信頼させる場合は <NAME>-ca.crt を入れてください
	* --build / --rebuild時に出力先へ install-<NAME>-ca.sh を自動生成します
	* CentOS7等の互換性を考慮し、デフォルトは RSA 4096bit + SHA-256 です
USAGE
	printf '\n'
}
print_info() {
	printf '[INFO] %s\n' "$1"
}

print_warn() {
	printf '[WARN] %s\n' "$1" >&2
}

print_error() {
	printf '[ERROR] %s\n' "$1" >&2
}

trim() {
	local value="$1"
	value="${value#"${value%%[![:space:]]*}"}"
	value="${value%"${value##*[![:space:]]}"}"
	printf '%s' "$value"
}

normalize_config_path() {
	local input_path="$1"
	local base_name

	base_name="$(basename "$input_path")"

	if [[ "$base_name" != *.* ]]; then
		printf '%s.conf' "$input_path"
	else
		printf '%s' "$input_path"
	fi
}


sanitize_dir_name() {
	local value="$1"

	value="${value,,}"
	if [[ "$value" == "*."* ]]; then
		value="${value#*.}"
	fi
	value="${value%.}"
	value="${value//[^a-z0-9._-]/-}"
	value="${value##.}"
	value="${value%%.}"

	[[ -n "$value" ]] || value="default"
	printf '%s' "$value"
}

is_common_second_level_suffix() {
	local suffix="$1"

	case "$suffix" in
		co.jp|ne.jp|or.jp|ac.jp|go.jp|ed.jp|gr.jp|lg.jp|co.uk|org.uk|gov.uk|ac.uk|com.au|net.au|org.au)
			return 0
			;;
		*)
			return 1
			;;
	esac
}

derive_domain_dir_from_cn() {
	local cn="$1"
	local domain
	local IFS='.'
	local -a labels=()
	local count
	local suffix2

	domain="$(sanitize_dir_name "$cn")"

	if is_valid_ip "$domain" || [[ "$domain" == "localhost" ]]; then
		printf '%s' "$domain"
		return 0
	fi

	read -r -a labels <<< "$domain"
	count="${#labels[@]}"

	if (( count >= 3 )); then
		suffix2="${labels[count-2]}.${labels[count-1]}"
		if is_common_second_level_suffix "$suffix2"; then
			printf '%s.%s.%s' "${labels[count-3]}" "${labels[count-2]}" "${labels[count-1]}"
			return 0
		fi
	fi

	if (( count >= 2 )); then
		printf '%s.%s' "${labels[count-2]}" "${labels[count-1]}"
	else
		printf '%s' "$domain"
	fi
}

join_path() {
	local base="$1"
	local child="$2"

	if [[ "$base" == "/" ]]; then
		printf '/%s' "$child"
	else
		printf '%s/%s' "${base%/}" "$child"
	fi
}

check_required_command() {
	local command_name="$1"

	command -v "$command_name" >/dev/null 2>&1 || {
		print_error "必要なコマンドが見つかりません: $command_name"
		exit 1
	}
}

is_valid_ip() {
	local ip="$1"
	local IFS='.'
	local -a octets=()
	local octet

	read -r -a octets <<< "$ip"
	[[ ${#octets[@]} -eq 4 ]] || return 1

	for octet in "${octets[@]}"; do
		[[ "$octet" =~ ^[0-9]{1,3}$ ]] || return 1
		(( octet >= 0 && octet <= 255 )) || return 1
	done

	return 0
}

is_valid_dns() {
	local dns="$1"
	local base_dns="$dns"
	local IFS='.'
	local -a labels=()
	local label

	[[ -n "$dns" ]] || return 1
	[[ "$dns" != *"="* ]] || return 1
	[[ "$dns" != .* ]] || return 1
	[[ "$dns" != *. ]] || return 1
	[[ "$dns" != *..* ]] || return 1

	if [[ "$dns" == "*."* ]]; then
		base_dns="${dns#*.}"
		[[ -n "$base_dns" ]] || return 1
	fi

	read -r -a labels <<< "$base_dns"
	[[ ${#labels[@]} -ge 1 ]] || return 1

	for label in "${labels[@]}"; do
		[[ -n "$label" ]] || return 1
		[[ "$label" =~ ^[A-Za-z0-9-]+$ ]] || return 1
		[[ "$label" != -* ]] || return 1
		[[ "$label" != *- ]] || return 1
		(( ${#label} <= 63 )) || return 1
	done

	return 0
}

backup_file() {
	local target="$1"
	local timestamp
	local backup_path

	timestamp="$(date +%Y%m%d_%H%M%S)"
	backup_path="${target}.bak.${timestamp}"
	mv -- "$target" "$backup_path"
	print_info "既存ファイルを退避しました: $backup_path"
}

prepare_overwrite_file() {
	local target="$1"
	local force_mode="$2"

	if [[ -e "$target" ]]; then
		if [[ "$force_mode" == "1" ]]; then
			backup_file "$target"
		else
			print_error "既存ファイルが存在します: $target"
			print_error "上書きしたい場合は --force を付けてください"
			exit 1
		fi
	fi
}

normalize_days() {
	local requested_days="$1"
	local label="$2"

	if (( requested_days > MAX_SAFE_DAYS )); then
		print_warn "${label}=${requested_days} はOpenSSLで扱えない可能性が高い為、実際の作成時は ${MAX_SAFE_DAYS} 日に丸めます"
		printf '%s' "$MAX_SAFE_DAYS"
	else
		printf '%s' "$requested_days"
	fi
}

supports_ed25519() {
	local temp_dir
	local result=1

	temp_dir="$(mktemp -d)" || return 1
	if openssl genpkey -algorithm ED25519 -out "$temp_dir/test.key" >/dev/null 2>&1; then
		result=0
	fi
	rm -rf "$temp_dir"
	return "$result"
}

resolve_key_algo() {
	local requested_algo="$1"

	case "$requested_algo" in
		rsa)
			printf 'rsa'
			;;
		ed25519)
			if supports_ed25519; then
				printf 'ed25519'
			else
				print_error "このOpenSSLではEd25519を利用できません"
				exit 1
			fi
			;;
		auto)
			if supports_ed25519; then
				printf 'ed25519'
			else
				printf 'rsa'
			fi
			;;
		*)
			print_error "KEY_ALGO / --algo は rsa / ed25519 / auto のいずれかで指定してください: $requested_algo"
			exit 1
			;;
	esac
}

detect_key_algo() {
	local key_path="$1"
	local first_line

	first_line="$(openssl pkey -in "$key_path" -text -noout 2>/dev/null | head -n 1)"

	if [[ "$first_line" == ED25519* ]]; then
		printf 'ed25519'
	else
		printf 'rsa'
	fi
}

generate_key() {
	local key_path="$1"
	local key_algo="$2"
	local label="$3"

	case "$key_algo" in
		rsa)
			openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "$key_path" >/dev/null 2>&1 || {
				print_error "${label}秘密鍵の作成に失敗しました"
				exit 1
			}
			;;
		ed25519)
			openssl genpkey -algorithm ED25519 -out "$key_path" >/dev/null 2>&1 || {
				print_error "${label}秘密鍵の作成に失敗しました"
				exit 1
			}
			;;
	esac

	chmod 600 "$key_path"
	print_info "${label}秘密鍵を作成しました: $key_path"
}

sign_args_for_ca_key() {
	local ca_key_path="$1"
	local ca_key_algo

	ca_key_algo="$(detect_key_algo "$ca_key_path")"

	if [[ "$ca_key_algo" == "ed25519" ]]; then
		printf '%s' ""
	else
		printf '%s' "-sha256"
	fi
}

write_init_config() {
	local config_path="$1"

	if [[ -e "$config_path" ]]; then
		print_error "既にファイルが存在します: $config_path"
		exit 1
	fi

	cat > "$config_path" <<'TEMPLATE'
# 開発用自己CA証明書作成用 設定ファイル
# 空行と # から始まる行は無視されます
NAME=example
OUT_DIR=./.ssl
# DOMAIN_DIR=example.com
DAYS=1000000
CA_DAYS=1000000
KEY_ALGO=rsa
C=JP
ST=Example
L=Example
O=Example
CN=*.example.com
CA_CN=Example Local Root CA

DNS=example.com
DNS=*.example.com
DNS=localhost

IP=127.0.0.1
# IP=192.168.0.10
TEMPLATE

	print_info "雛形を作成しました: $config_path"
	printf '\n'
}

write_ca_config() {
	local ca_cnf_path="$1"
	local country="$2"
	local state="$3"
	local locality="$4"
	local organization="$5"
	local ca_common_name="$6"

	cat > "$ca_cnf_path" <<EOF_CNF
[ req ]
default_bits       = 4096
default_md         = sha256
prompt             = no
encrypt_key        = no
distinguished_name = req_distinguished_name
x509_extensions    = v3_ca

[ req_distinguished_name ]
C  = ${country}
ST = ${state}
L  = ${locality}
O  = ${organization}
CN = ${ca_common_name}

[ v3_ca ]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
EOF_CNF
}

write_server_config() {
	local cnf_path="$1"
	local name="$2"
	local country="$3"
	local state="$4"
	local locality="$5"
	local organization="$6"
	local common_name="$7"
	local dns_index=0
	local ip_index=0
	local value

	shift 7
	local -a dns_list=()
	local -a ip_list=()
	local mode="dns"

	while [[ $# -gt 0 ]]; do
		case "$1" in
			--ip-list)
				mode="ip"
				shift
				continue
				;;
		esac

		if [[ "$mode" == "dns" ]]; then
			dns_list+=("$1")
		else
			ip_list+=("$1")
		fi
		shift
	done

	cat > "$cnf_path" <<EOF_CNF
[ req ]
default_bits       = 4096
default_md         = sha256
default_keyfile    = ${name}.key
prompt             = no
encrypt_key        = no
distinguished_name = req_distinguished_name
req_extensions     = v3_req

[ req_distinguished_name ]
C  = ${country}
ST = ${state}
L  = ${locality}
O  = ${organization}
CN = ${common_name}

[ v3_req ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[ alt_names ]
EOF_CNF

	for value in "${dns_list[@]}"; do
		dns_index=$((dns_index + 1))
		printf 'DNS.%d = %s\n' "$dns_index" "$value" >> "$cnf_path"
	done

	for value in "${ip_list[@]}"; do
		ip_index=$((ip_index + 1))
		printf 'IP.%d  = %s\n' "$ip_index" "$value" >> "$cnf_path"
	done
}


write_ca_installer_script() {
	local installer_path="$1"
	local default_cert_name="$2"

	cat > "$installer_path" <<'EOF_INSTALLER'
#!/bin/bash

set -Eeuo pipefail

SCRIPT_NAME="$(basename "$0")"
VERSION="1.1.1"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEFAULT_CERT_NAME="__DEFAULT_CERT_NAME__"
CERT_SRC=""
DRY_RUN="0"
UNINSTALL_MODE="0"

print_help() {
	cat <<USAGE
【開発用CA証明書インストールスクリプト v${VERSION}】
使い方:
	${SCRIPT_NAME}
	${SCRIPT_NAME} --cert <CA証明書ファイル>
	${SCRIPT_NAME} --uninstall
	${SCRIPT_NAME} --cert <CA証明書ファイル> --uninstall
	${SCRIPT_NAME} --dry-run
	${SCRIPT_NAME} --help

説明:
	Ubuntu/Debian系、Red Hat系(CentOS/RHEL/AlmaLinux/Rocky Linux/Fedora等)を自動判定し、OSに合わせてCA証明書を信頼ストアへ追加または削除します。

既定値:
	証明書ファイル: ${DEFAULT_CERT_NAME}
	探索場所      : このスクリプトと同じディレクトリ

対応OS:
	Ubuntu / Debian系:
		/usr/local/share/ca-certificates/ へ配置し、update-ca-certificates を実行します。

	Red Hat系:
		/etc/pki/ca-trust/source/anchors/ へ配置し、update-ca-trust enable と update-ca-trust extract を実行します。

注意:
	* rootユーザーで実行してください
	* インストールするのはCA単体の証明書です
	* fullchainやサーバー証明書ではなく、Basic Constraints が CA:TRUE の証明書を指定してください
	* --uninstall時は、指定した証明書ファイル名と同名のファイルを信頼ストアから削除します
USAGE
	printf '\n'
}

print_info() {
	printf '[INFO] %s\n' "$1"
}

print_error() {
	printf '[ERROR] %s\n' "$1" >&2
}

run_cmd() {
	if [[ "$DRY_RUN" == "1" ]]; then
		printf '[DRY-RUN]'
		printf ' %q' "$@"
		printf '\n'
		return 0
	fi

	"$@"
}

command_exists() {
	command -v "$1" >/dev/null 2>&1
}

read_os_release_value() {
	local key="$1"
	local value=""

	[[ -f /etc/os-release ]] || return 1
	value="$(grep -E "^${key}=" /etc/os-release | head -n 1 | cut -d= -f2- | tr -d '"' || true)"
	printf '%s' "$value"
}

contains_word() {
	local haystack=" $1 "
	local needle="$2"

	[[ "$haystack" == *" $needle "* ]]
}

detect_os_family() {
	local id=""
	local id_like=""
	local combined=""

	id="$(read_os_release_value ID || true)"
	id_like="$(read_os_release_value ID_LIKE || true)"
	combined="$id $id_like"

	if contains_word "$combined" "ubuntu" || contains_word "$combined" "debian"; then
		printf 'debian'
		return 0
	fi

	if contains_word "$combined" "rhel" || contains_word "$combined" "redhat" || contains_word "$combined" "centos" || contains_word "$combined" "fedora" || contains_word "$combined" "almalinux" || contains_word "$combined" "rocky" || contains_word "$combined" "amzn" || contains_word "$combined" "ol"; then
		printf 'redhat'
		return 0
	fi

	return 1
}

resolve_cert_src() {
	if [[ -n "$CERT_SRC" ]]; then
		printf '%s' "$CERT_SRC"
		return 0
	fi

	printf '%s/%s' "$SCRIPT_DIR" "$DEFAULT_CERT_NAME"
}

cert_store_basename() {
	local cert_path="$1"
	local basename_cert

	basename_cert="$(basename "$cert_path")"
	if [[ "$basename_cert" != *.crt ]]; then
		basename_cert="${basename_cert}.crt"
	fi

	printf '%s' "$basename_cert"
}

validate_cert_file() {
	local cert_path="$1"
	local cert_count="0"
	local basic_constraints=""

	[[ -f "$cert_path" ]] || {
		print_error "証明書が見つかりません: $cert_path"
		print_error "既定では、スクリプトと同じディレクトリの ${DEFAULT_CERT_NAME} を探します。"
		exit 1
	}

	[[ -s "$cert_path" ]] || {
		print_error "証明書ファイルが空です: $cert_path"
		exit 1
	}

	command_exists openssl || {
		print_error "openssl コマンドが見つかりません。"
		exit 1
	}

	openssl x509 -in "$cert_path" -noout >/dev/null 2>&1 || {
		print_error "証明書として読み込めません: $cert_path"
		exit 1
	}

	cert_count="$(grep -c 'BEGIN CERTIFICATE' "$cert_path" || true)"
	if [[ "$cert_count" != "1" ]]; then
		print_error "CA単体の証明書を指定してください。検出した証明書数: $cert_count"
		print_error "fullchainではなく、CA単体の証明書を指定してください。"
		exit 1
	fi

	basic_constraints="$(openssl x509 -in "$cert_path" -noout -text | grep -A2 'Basic Constraints' || true)"
	printf '%s\n' "$basic_constraints" | grep -q 'CA:TRUE' || {
		print_error "CA証明書ではありません。Basic Constraints に CA:TRUE が必要です。"
		print_error "指定ファイル: $cert_path"
		exit 1
	}
}

install_debian() {
	local cert_path="$1"
	local basename_cert
	local cert_dst

	command_exists update-ca-certificates || {
		print_error "update-ca-certificates コマンドが見つかりません。"
		print_error "Ubuntu/Debian系では ca-certificates パッケージが必要です。"
		exit 1
	}

	basename_cert="$(cert_store_basename "$cert_path")"
	cert_dst="/usr/local/share/ca-certificates/$basename_cert"

	print_info "OS種別: Ubuntu/Debian系"
	print_info "コピー元: $cert_path"
	print_info "コピー先: $cert_dst"

	run_cmd mkdir -p /usr/local/share/ca-certificates
	run_cmd cp -a "$cert_path" "$cert_dst"
	run_cmd chmod 644 "$cert_dst"
	run_cmd update-ca-certificates

	print_info "完了しました: $cert_dst を信頼済みCAに追加しました。"
	printf '\n'
}

install_redhat() {
	local cert_path="$1"
	local basename_cert
	local cert_dst

	command_exists update-ca-trust || {
		print_error "update-ca-trust コマンドが見つかりません。"
		print_error "Red Hat系では ca-certificates パッケージが必要です。"
		exit 1
	}

	basename_cert="$(cert_store_basename "$cert_path")"
	cert_dst="/etc/pki/ca-trust/source/anchors/$basename_cert"

	print_info "OS種別: Red Hat系"
	print_info "コピー元: $cert_path"
	print_info "コピー先: $cert_dst"

	run_cmd mkdir -p /etc/pki/ca-trust/source/anchors
	run_cmd cp -a "$cert_path" "$cert_dst"
	run_cmd chmod 644 "$cert_dst"
	run_cmd update-ca-trust enable
	run_cmd update-ca-trust extract

	print_info "完了しました: $cert_dst を信頼済みCAに追加しました。"
	printf '\n'
}

uninstall_debian() {
	local cert_path="$1"
	local basename_cert
	local cert_dst

	command_exists update-ca-certificates || {
		print_error "update-ca-certificates コマンドが見つかりません。"
		exit 1
	}

	basename_cert="$(cert_store_basename "$cert_path")"
	cert_dst="/usr/local/share/ca-certificates/$basename_cert"

	print_info "OS種別: Ubuntu/Debian系"
	print_info "削除対象: $cert_dst"

	if [[ -e "$cert_dst" ]]; then
		run_cmd rm -f "$cert_dst"
	else
		print_info "削除対象は既に存在しません: $cert_dst"
	fi

	run_cmd update-ca-certificates --fresh
	print_info "完了しました: $cert_dst を信頼済みCAから削除しました。"
	printf '\n'
}

uninstall_redhat() {
	local cert_path="$1"
	local basename_cert
	local cert_dst

	command_exists update-ca-trust || {
		print_error "update-ca-trust コマンドが見つかりません。"
		exit 1
	}

	basename_cert="$(cert_store_basename "$cert_path")"
	cert_dst="/etc/pki/ca-trust/source/anchors/$basename_cert"

	print_info "OS種別: Red Hat系"
	print_info "削除対象: $cert_dst"

	if [[ -e "$cert_dst" ]]; then
		run_cmd rm -f "$cert_dst"
	else
		print_info "削除対象は既に存在しません: $cert_dst"
	fi

	run_cmd update-ca-trust enable
	run_cmd update-ca-trust extract
	print_info "完了しました: $cert_dst を信頼済みCAから削除しました。"
	printf '\n'
}

main() {
	local cert_path
	local os_family

	while [[ $# -gt 0 ]]; do
		case "$1" in
			--cert)
				if [[ -z "${2:-}" || "${2:-}" == --* ]]; then
					print_error "--cert の後にCA証明書ファイルを指定してください。"
					exit 1
				fi
				CERT_SRC="$2"
				shift 2
				;;
			--uninstall)
				UNINSTALL_MODE="1"
				shift
				;;
			--dry-run)
				DRY_RUN="1"
				shift
				;;
			--help|-h)
				print_help
				exit 0
				;;
			*)
				print_error "不明な引数です: $1"
				print_help
				exit 1
				;;
		esac
	done

	if [[ "$(id -u)" -ne 0 ]]; then
		print_error "rootユーザーで実行してください。"
		exit 1
	fi

	cert_path="$(resolve_cert_src)"
	if [[ "$UNINSTALL_MODE" != "1" ]]; then
		validate_cert_file "$cert_path"
	fi

	os_family="$(detect_os_family || true)"
	case "$os_family" in
		debian)
			if [[ "$UNINSTALL_MODE" == "1" ]]; then
				uninstall_debian "$cert_path"
			else
				install_debian "$cert_path"
			fi
			;;
		redhat)
			if [[ "$UNINSTALL_MODE" == "1" ]]; then
				uninstall_redhat "$cert_path"
			else
				install_redhat "$cert_path"
			fi
			;;
		*)
			print_error "対応していないOS、またはOS判定に失敗しました。"
			if [[ -f /etc/os-release ]]; then
				print_error "参考情報: $(grep -E '^(ID|ID_LIKE|PRETTY_NAME)=' /etc/os-release | tr '\n' ' ')"
			fi
			exit 1
			;;
	esac
}

main "$@"
EOF_INSTALLER

	sed -i "s|__DEFAULT_CERT_NAME__|${default_cert_name}|g" "$installer_path"
	chmod 755 "$installer_path"
	print_info "CAインストール/削除スクリプトを作成しました: $installer_path"
}

build_cert() {
	local config_path="$1"
	local force_mode="$2"
	local with_server_crt="$3"
	local rotate_key="$4"
	local rotate_ca="$5"
	local option_algo="$6"
	local no_installer="$7"
	local line_no=0
	local line
	local key
	local value
	local first_dns=""
	local name=""
	local out_dir="$DEFAULT_OUT_DIR"
	local base_out_dir=""
	local domain_dir=""
	local days="$DEFAULT_DAYS"
	local ca_days="$DEFAULT_CA_DAYS"
	local effective_days
	local effective_ca_days
	local country="JP"
	local state=""
	local locality=""
	local organization=""
	local common_name=""
	local ca_common_name=""
	local requested_algo="$DEFAULT_KEY_ALGO"
	local key_algo
	local ca_key_algo
	local sign_args
	local serial
	local cnf_path
	local key_path
	local csr_path
	local crt_path
	local ca_cnf_path
	local ca_key_path
	local ca_crt_path
	local server_crt_path
	local temp_server_crt_path
	local output_server_crt_path
	local installer_path
	local ca_exists="0"
	local server_key_exists="0"
	local ca_basic_constraints
	local server_basic_constraints
	local modulus_key
	local modulus_crt

	declare -a dns_list=()
	declare -a ip_list=()

	[[ -f "$config_path" ]] || {
		print_error "設定ファイルが見つかりません: $config_path"
		exit 1
	}

	check_required_command openssl
	check_required_command grep
	check_required_command sed
	check_required_command awk

	while IFS= read -r line || [[ -n "$line" ]]; do
		line_no=$((line_no + 1))
		line="$(trim "$line")"

		[[ -z "$line" ]] && continue
		[[ "$line" == \#* ]] && continue
		[[ "$line" == *=* ]] || {
			print_error "設定ファイル ${line_no} 行目の形式が不正です: $line"
			exit 1
		}

		key="$(trim "${line%%=*}")"
		value="$(trim "${line#*=}")"

		[[ -n "$key" ]] || {
			print_error "設定ファイル ${line_no} 行目のキーが空です"
			exit 1
		}

		case "$key" in
			NAME)
				name="$value"
				;;
			OUT_DIR)
				out_dir="$value"
				;;
			DOMAIN_DIR)
				domain_dir="$value"
				;;
			DAYS)
				days="$value"
				;;
			CA_DAYS)
				ca_days="$value"
				;;
			KEY_ALGO)
				requested_algo="$value"
				;;
			C)
				country="$value"
				;;
			ST)
				state="$value"
				;;
			L)
				locality="$value"
				;;
			O)
				organization="$value"
				;;
			CN)
				common_name="$value"
				;;
			CA_CN)
				ca_common_name="$value"
				;;
			DNS)
				is_valid_dns "$value" || {
					print_error "設定ファイル ${line_no} 行目の DNS 名が不正です: $value"
					exit 1
				}
				dns_list+=("$value")
				if [[ -z "$first_dns" ]]; then
					first_dns="$value"
				fi
				;;
			IP)
				is_valid_ip "$value" || {
					print_error "設定ファイル ${line_no} 行目の IP アドレスが不正です: $value"
					exit 1
				}
				ip_list+=("$value")
				;;
			*)
				print_warn "未知のキーを無視します (${line_no} 行目): $key"
				;;
		esac
	done < "$config_path"

	if [[ -n "$option_algo" ]]; then
		requested_algo="$option_algo"
	fi

	[[ -n "$name" ]] || {
		print_error "NAME は必須です"
		exit 1
	}

	[[ "$name" =~ ^[A-Za-z0-9._-]+$ ]] || {
		print_error "NAME には半角英数字、.、_、- のみ使用してください: $name"
		exit 1
	}

	[[ "$days" =~ ^[0-9]+$ ]] || {
		print_error "DAYS は数値で指定してください: $days"
		exit 1
	}

	[[ "$ca_days" =~ ^[0-9]+$ ]] || {
		print_error "CA_DAYS は数値で指定してください: $ca_days"
		exit 1
	}

	(( days > 0 )) || {
		print_error "DAYS は 1 以上で指定してください"
		exit 1
	}

	(( ca_days > 0 )) || {
		print_error "CA_DAYS は 1 以上で指定してください"
		exit 1
	}

	[[ -n "$country" ]] || {
		print_error "C は必須です"
		exit 1
	}

	[[ ${#dns_list[@]} -gt 0 || ${#ip_list[@]} -gt 0 ]] || {
		print_error "DNS または IP を 1 つ以上指定してください"
		exit 1
	}

	if [[ -z "$common_name" ]]; then
		[[ -n "$first_dns" ]] || {
			print_error "CN 未指定時は DNS を 1 つ以上指定してください"
			exit 1
		}
		common_name="$first_dns"
	fi

	if [[ -z "$domain_dir" ]]; then
		domain_dir="$(derive_domain_dir_from_cn "$common_name")"
	else
		domain_dir="$(sanitize_dir_name "$domain_dir")"
	fi

	[[ "$domain_dir" =~ ^[A-Za-z0-9._-]+$ ]] || {
		print_error "DOMAIN_DIR に使用できない文字が含まれています: $domain_dir"
		exit 1
	}

	base_out_dir="$out_dir"
	out_dir="$(join_path "$base_out_dir" "$domain_dir")"
	print_info "出力先ディレクトリ: $out_dir"

	if [[ -z "$ca_common_name" ]]; then
		ca_common_name="${name} Local Root CA"
	fi

	effective_days="$(normalize_days "$days" "DAYS")"
	effective_ca_days="$(normalize_days "$ca_days" "CA_DAYS")"
	key_algo="$(resolve_key_algo "$requested_algo")"

	mkdir -p -- "$out_dir" || {
		print_error "出力先ディレクトリを作成できませんでした: $out_dir"
		exit 1
	}

	cnf_path="$out_dir/$name.cnf"
	key_path="$out_dir/$name.key"
	csr_path="$out_dir/$name.csr"
	crt_path="$out_dir/$name.crt"
	ca_cnf_path="$out_dir/$name-ca.cnf"
	ca_key_path="$out_dir/$name-ca.key"
	ca_crt_path="$out_dir/$name-ca.crt"
	server_crt_path="$out_dir/$name-server.crt"
	temp_server_crt_path="$out_dir/.${name}-server.tmp.crt"
	installer_path="$out_dir/install-${name}-ca.sh"

	prepare_overwrite_file "$cnf_path" "$force_mode"
	prepare_overwrite_file "$csr_path" "$force_mode"
	prepare_overwrite_file "$crt_path" "$force_mode"
	if [[ "$no_installer" != "1" ]]; then
		prepare_overwrite_file "$installer_path" "$force_mode"
	fi

	if [[ "$with_server_crt" == "1" ]]; then
		prepare_overwrite_file "$server_crt_path" "$force_mode"
		output_server_crt_path="$server_crt_path"
	else
		if [[ -e "$server_crt_path" && "$force_mode" == "1" ]]; then
			backup_file "$server_crt_path"
		fi
		output_server_crt_path="$temp_server_crt_path"
		rm -f "$temp_server_crt_path"
	fi

	if [[ -e "$ca_key_path" || -e "$ca_crt_path" ]]; then
		if [[ -e "$ca_key_path" && -e "$ca_crt_path" ]]; then
			ca_exists="1"
		else
			print_error "CA秘密鍵とCA証明書の片方だけが存在します"
			print_error "CAを作り直す場合は --rotate-ca --force を指定してください"
			exit 1
		fi
	fi

	if [[ "$rotate_ca" == "1" ]]; then
		if [[ "$ca_exists" == "1" ]]; then
			prepare_overwrite_file "$ca_key_path" "$force_mode"
			prepare_overwrite_file "$ca_crt_path" "$force_mode"
			prepare_overwrite_file "$ca_cnf_path" "$force_mode"
		fi
		ca_exists="0"
	fi

	if [[ "$ca_exists" == "1" ]]; then
		print_info "既存CAを再利用します: $ca_crt_path"
	else
		prepare_overwrite_file "$ca_cnf_path" "$force_mode"
		write_ca_config "$ca_cnf_path" "$country" "$state" "$locality" "$organization" "$ca_common_name"
		print_info "CA cnf を作成しました: $ca_cnf_path"
		generate_key "$ca_key_path" "$key_algo" "CA"
		ca_key_algo="$(detect_key_algo "$ca_key_path")"
		sign_args="$(sign_args_for_ca_key "$ca_key_path")"
		# shellcheck disable=SC2086
		openssl req -x509 -new -key "$ca_key_path" -days "$effective_ca_days" -out "$ca_crt_path" -config "$ca_cnf_path" $sign_args >/dev/null 2>&1 || {
			print_error "CA証明書の作成に失敗しました"
			exit 1
		}
		chmod 644 "$ca_crt_path"
		print_info "CA証明書を作成しました: $ca_crt_path"
	fi

	if [[ -e "$key_path" ]]; then
		if [[ "$rotate_key" == "1" ]]; then
			prepare_overwrite_file "$key_path" "$force_mode"
			server_key_exists="0"
		else
			server_key_exists="1"
		fi
	fi

	if [[ "$server_key_exists" == "1" ]]; then
		print_info "既存サーバー秘密鍵を再利用します: $key_path"
	else
		generate_key "$key_path" "$key_algo" "サーバー"
	fi

	write_server_config "$cnf_path" "$name" "$country" "$state" "$locality" "$organization" "$common_name" "${dns_list[@]}" --ip-list "${ip_list[@]}"
	print_info "サーバー cnf を作成しました: $cnf_path"

	openssl req -new -key "$key_path" -out "$csr_path" -config "$cnf_path" >/dev/null 2>&1 || {
		print_error "CSR の作成に失敗しました"
		exit 1
	}
	print_info "CSR を作成しました: $csr_path"

	serial="$(openssl rand -hex 16 2>/dev/null)"
	[[ -n "$serial" ]] || {
		print_error "シリアル番号の作成に失敗しました"
		exit 1
	}

	sign_args="$(sign_args_for_ca_key "$ca_key_path")"
	# shellcheck disable=SC2086
	openssl x509 -req -in "$csr_path" -CA "$ca_crt_path" -CAkey "$ca_key_path" -set_serial "0x${serial}" -out "$output_server_crt_path" -days "$effective_days" -extensions v3_req -extfile "$cnf_path" $sign_args >/dev/null 2>&1 || {
		print_error "サーバー証明書の作成に失敗しました"
		exit 1
	}
	chmod 644 "$output_server_crt_path"

	if [[ "$with_server_crt" == "1" ]]; then
		print_info "サーバー証明書単体を作成しました: $server_crt_path"
	fi

	cat "$output_server_crt_path" "$ca_crt_path" > "$crt_path" || {
		print_error "fullchain CRT の作成に失敗しました"
		exit 1
	}
	chmod 644 "$crt_path"
	print_info "fullchain CRT を作成しました: $crt_path"

	if [[ "$with_server_crt" != "1" ]]; then
		rm -f "$temp_server_crt_path"
	fi

	if [[ "$no_installer" != "1" ]]; then
		write_ca_installer_script "$installer_path" "$(basename "$ca_crt_path")"
	fi

	modulus_key="$(openssl pkey -in "$key_path" -pubout 2>/dev/null | openssl md5 2>/dev/null)"
	modulus_crt="$(openssl x509 -in "$crt_path" -pubkey -noout 2>/dev/null | openssl md5 2>/dev/null)"

	if [[ -n "$modulus_key" && "$modulus_key" == "$modulus_crt" ]]; then
		print_info "key と crt の対応確認: OK"
	else
		print_warn "key と crt の対応確認: NG"
	fi

	ca_basic_constraints="$(openssl x509 -in "$ca_crt_path" -noout -text | grep -A1 'Basic Constraints' | tail -n 1 | sed 's/^[[:space:]]*//')"
	server_basic_constraints="$(openssl x509 -in "$crt_path" -noout -text | grep -A1 'Basic Constraints' | tail -n 1 | sed 's/^[[:space:]]*//')"

	print_info "CA証明書のBasic Constraints: $ca_basic_constraints"
	print_info "サーバー証明書のBasic Constraints: $server_basic_constraints"
	print_info "fullchain内の証明書数: $(grep -c 'BEGIN CERTIFICATE' "$crt_path")"
	print_info "サーバー証明書の発行先/発行元:"
	openssl x509 -in "$crt_path" -noout -subject -issuer -dates

	cat <<EOF_DONE

作成完了:
	DOMAIN DIR    : $domain_dir
	FULLCHAIN CRT : $crt_path
	SERVER KEY    : $key_path
	CA CRT        : $ca_crt_path
	CA KEY        : $ca_key_path
	SERVER CNF    : $cnf_path
	SERVER CSR    : $csr_path
	INSTALLER     : $installer_path

nginx設定例:
	ssl_certificate $crt_path;
	ssl_certificate_key $key_path;

クライアント信頼用:
	$ca_crt_path
EOF_DONE

	if [[ "$rotate_ca" == "1" ]]; then
		print_warn "CAを作り直した為、Windows / CentOS7 / Ubuntu等のクライアント側でCAの入れ直しが必要です"
	fi

	printf '\n'
}

main() {
	local mode=""
	local config_path=""
	local force_mode="0"
	local with_server_crt="0"
	local rotate_key="0"
	local rotate_ca="0"
	local option_algo=""
	local no_installer="0"

	if [[ $# -eq 0 ]]; then
		print_help
		exit 1
	fi

	while [[ $# -gt 0 ]]; do
		case "$1" in
			--init)
				if [[ $# -lt 2 || "${2:-}" == --* ]]; then
					print_error "--init には設定ファイル名が必要です"
					exit 1
				fi
				mode="init"
				config_path="$(normalize_config_path "$2")"
				shift 2
				;;
			--build)
				if [[ $# -lt 2 || "${2:-}" == --* ]]; then
					print_error "--build には設定ファイル名が必要です"
					exit 1
				fi
				mode="build"
				config_path="$(normalize_config_path "$2")"
				shift 2
				;;
			--rebuild)
				if [[ $# -lt 2 || "${2:-}" == --* ]]; then
					print_error "--rebuild には設定ファイル名が必要です"
					exit 1
				fi
				mode="build"
				force_mode="1"
				config_path="$(normalize_config_path "$2")"
				shift 2
				;;
			--force)
				force_mode="1"
				shift
				;;
			--with-server-crt)
				with_server_crt="1"
				shift
				;;
			--rotate-key)
				rotate_key="1"
				shift
				;;
			--rotate-ca)
				rotate_ca="1"
				shift
				;;
			--no-installer)
				no_installer="1"
				shift
				;;
			--algo)
				if [[ $# -lt 2 || "${2:-}" == --* ]]; then
					print_error "--algo には rsa / ed25519 / auto のいずれかが必要です"
					exit 1
				fi
				option_algo="$2"
				shift 2
				;;
			--help|-h)
				print_help
				exit 0
				;;
			*)
				print_error "不明な引数です: $1"
				print_help
				exit 1
				;;
		esac
	done

	[[ -n "$mode" ]] || {
		print_error "--init、--build、または --rebuild を指定してください"
		exit 1
	}

	case "$mode" in
		init)
			write_init_config "$config_path"
			;;
		build)
			build_cert "$config_path" "$force_mode" "$with_server_crt" "$rotate_key" "$rotate_ca" "$option_algo" "$no_installer"
			;;
	esac
}

main "$@"
