#!/bin/bash

set -Eeuo pipefail

SCRIPT_NAME="$(basename "$0")"
VERSION="1.2.0"
CERT_SRC=""
DRY_RUN="0"
UNINSTALL_MODE="0"

print_help() {
	cat <<USAGE
【開発用CA証明書インストールスクリプト v${VERSION}】
使い方:
	${SCRIPT_NAME} --cert <CA証明書ファイル>
	${SCRIPT_NAME} --cert <CA証明書ファイル> --uninstall
	${SCRIPT_NAME} --uninstall --cert <CA証明書ファイル>
	${SCRIPT_NAME} --dry-run --cert <CA証明書ファイル>
	${SCRIPT_NAME} --help

説明:
	Ubuntu/Debian系、Red Hat系(CentOS/RHEL/AlmaLinux/Rocky Linux/Fedora等)を自動判定し、OSに合わせてCA証明書を信頼ストアへ追加または削除します。
	CA証明書ファイルは必ず --cert で指定してください。相対パス、絶対パスのどちらにも対応しています。

例:
	${SCRIPT_NAME} --cert ./example-ca.crt
	${SCRIPT_NAME} --cert /path/to/example-ca.crt
	${SCRIPT_NAME} --cert ./example-ca.crt --uninstall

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
	printf '
'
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
	printf '%s' "$CERT_SRC"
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
		print_error "fullchainではなく、例として example-ca.crt のようなCA証明書を指定してください。"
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

	if [[ -z "$CERT_SRC" ]]; then
		print_error "--cert でCA証明書ファイルを指定してください。"
		print_help
		exit 1
	fi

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
			printf '
'
			;;
		redhat)
			if [[ "$UNINSTALL_MODE" == "1" ]]; then
				uninstall_redhat "$cert_path"
			else
				install_redhat "$cert_path"
			fi
			printf '
'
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
