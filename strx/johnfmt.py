"""
johnfmt.py — hash 形态识别 + John the Ripper 兼容输出。

"提串"的最终目的通常是把疑似 hash/凭据串交给 john 去跑。本模块做两件事：

  1. identify_hash(s): 根据字符串形态（正则）推断它可能是什么 hash，
     并给出对应的 john --format=... 名称与 hashcat 模式号（参考）。
     思路借鉴 hash-identifier / hashcat 的 example hashes 与 john 各 *_fmt 模块。

  2. 生成 john 可直接读取的输入行（user:hash 或 hash 本体）。

注意：形态识别只是"猜测"，同一个 32 位 hex 可能是 md5/ntlm/lm 等，
因此返回候选列表而非唯一结论。
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

# (正则, john格式名, hashcat模式, 说明)
#
# 覆盖范围对照 hashcat example_hashes（828 个模式）。这里只收录「形态可唯一/高概率识别」
# 的格式：带独特前缀（$xxx$、{XXX}）、独特结构或独特字符集者。以下三类**有意不逐条收录**：
#   1) 纯文本类：99999 Plaintext、2000 STDOUT、36000/36001 BIP39 助记词、73000/74000 泛型桥接；
#   2) 泛型裸摘要 / 加盐·复合配方：md5、sha1/2/3、sha512crypt 之外的各种 md5($pass.$salt)、
#      sha1(sha1($pass))、HMAC-* 等——其样例只是「定长 hex」或「hex:十进制盐」，形态上无法与
#      其它同长度摘要区分，统一由下方 raw-md5/raw-sha1/... 与「32hex 多候选」提示兜底；
#   3) 文件型格式：LUKS(14600/29511+)、DMG 整盘等需 *2john 从文件提取（strx 已有对应 handler，
#      其中 $luks$/$dmg$ 等前缀仍在此登记以便回认）。
# hashcat 模式号取自官方 example_hashes；john 格式名为尽力而为的提示（本模块定位为"猜测"）。
HASH_RULES: List[Tuple[re.Pattern, str, Optional[int], str]] = [
    # ---- crypt(3) 家族（带 $ 前缀，可唯一确定）----
    (re.compile(r"^\$1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}$"), "md5crypt", 500, "md5crypt ($1$)"),
    (re.compile(r"^\$apr1\$[./0-9A-Za-z]{1,8}\$[./0-9A-Za-z]{22}$"), "dumb16", 1600, "Apache APR1 md5 ($apr1$)"),
    (re.compile(r"^\$2[ayb]?\$\d{2}\$[./A-Za-z0-9]{53}$"), "bcrypt", 3200, "bcrypt ($2a/$2b/$2y$)；含 bcrypt(md5/sha1/sha256/sha512) 包装 25600/25800/28400/30600"),
    (re.compile(r"^\$bcrypt-sha256\$"), "bcrypt-sha256", 30601, "bcrypt(HMAC-SHA256) $bcrypt-sha256$"),
    (re.compile(r"^\$5\$[./0-9A-Za-z]{0,16}\$[./0-9A-Za-z]{43}$"), "sha256crypt", 7400, "sha256crypt ($5$)"),
    (re.compile(r"^\$6\$[./0-9A-Za-z]{0,16}\$[./0-9A-Za-z]{86}$"), "sha512crypt", 1800, "sha512crypt ($6$)"),
    (re.compile(r"^\$2a\$\$[./0-9A-Za-z]{1,23}$"), "bcrypt", 3200, "bcrypt"),
    # scrypt（john 格式）：$7$ + 10字符N/r/p参数块 + salt(无分隔,至最后一个$) + $ + 40+字符派生密钥。
    # 仅前缀 ^\$7\$ 会把二进制里的随机 "$7$.." 误判，故要求完整结构（参数块须为10个base64字符）。
    (re.compile(r"^\$7\$[./0-9A-Za-z]{10}[^$]*\$[./0-9A-Za-z]{40,}$"),
     "scrypt", 8900, "scrypt ($7$)；scryptcrypt=36300、Scrypt-Jane/Yescrypt 桥接 70100/70200"),
    # argon2：$argon2id$v=19$m=..,t=..,p=..$salt$hash（要求 v= 版本参数；修正旧 (id|i,d)? 笔误）
    (re.compile(r"^\$argon2(id|i|d)?\$v=\d+\$"), "argon2", 34000, "argon2 (Argon2)；Argon2id 桥接=70000"),

    # ---- 扩展密码哈希方案（独特前缀）----
    (re.compile(r"^\$P\$[./0-9A-Za-z]{31}$"), "phpass", 400, "PHPass/phppsb $P$（WordPress/Joomla/phpBB 等）"),
    (re.compile(r"^\$H\$[./0-9A-Za-z]{31}$"), "phpass-md5", 40079, "PHPass md5($pass) $H$"),
    (re.compile(r"^\$md5,rounds=\d+\$"), "sunmd5", 3300, "MD5(Sun) SunMD5 $md5,rounds="),
    (re.compile(r"^\$B\$[0-9]+\$[0-9a-fA-F]{32}$"), "mediawiki", 3711, "MediaWiki B 类 $B$salt$hash"),
    (re.compile(r"^\$S\$[0-9A-Za-z./]{30,}$"), "drupal7", 40020, "Drupal7 $S$salt$hash"),
    (re.compile(r"^sha1\$[0-9A-Za-z.]+\$[0-9a-fA-F]{40}$"), "django", 124, "Django (SHA-1) sha1$iter$salt$hash"),
    (re.compile(r"^pbkdf2_sha\d+\$"), "django-pbkdf2", 40022, "Django (PBKDF2) pbkdf2_sha256$iter$salt$hash"),
    (re.compile(r"^\$y\$"), "yescrypt", 36100, "yescrypt $y$"),
    (re.compile(r"^\$gy\$"), "gost-yescrypt", 36200, "gost-yescrypt $gy$"),
    (re.compile(r"^\$sm3\$"), "sm3", 35100, "sm3crypt (SM3, Unix) $sm3$"),
    (re.compile(r"^\$sha1\$\d+\$"), "sha1crypt", 40038, "Juniper/NetBSD sha1crypt $sha1$iter$salt$hash"),
    (re.compile(r"^\$ml\$"), "macosx", 40018, "macOS v10.8+ PBKDF2-SHA512 $ml$"),
    (re.compile(r"^grub\.pbkdf2\."), "grub", 40019, "GRUB 2 grub.pbkdf2.<hash>.<iter>.<salt>.<hash>"),
    (re.compile(r"^\$shiro1\$"), "shiro", 40035, "Apache Shiro $shiro1$（SHA-256=40179）"),
    (re.compile(r"^\$wp\$2y\$"), "wordpress", 35500, "Wordpress bcrypt(hmac-sha384) $wp$2y$"),
    (re.compile(r"^\$SHA\$[0-9]+\$"), "authme", 20711, "AuthMe sha256 $SHA$salt$hash"),
    (re.compile(r"^md5\$\d+\$[0-9a-fA-F]{32}$"), "werkzeug-md5", 30000, "Python Werkzeug MD5 md5$salt$hash"),
    (re.compile(r"^sha256\$\d+\$[0-9a-fA-F]{64}$"), "werkzeug-sha256", 30120, "Python Werkzeug SHA256 sha256$salt$hash"),
    (re.compile(r"^\$PHPS\$"), "phps", 2612, "PHPS $PHPS$"),
    (re.compile(r"^\$cryptoapi\$"), "cryptoapi", 14500, "Linux Kernel Crypto API (2.4) $cryptoapi$"),

    # ---- LDAP / 目录服务 ----
    (re.compile(r"^\{SSHA256\}[A-Za-z0-9+/=]+$"), "openldap-ssha256", 1411, "LDAP {SSHA256}"),
    (re.compile(r"^\{SSHA512\}[A-Za-z0-9+/=]+$"), "openldap-ssha512", 1711, "LDAP {SSHA512}"),
    (re.compile(r"^\{smd5\}"), "aix-smd5", 6300, "AIX {smd5}"),
    (re.compile(r"^\{ssha1\}"), "aix-ssha1", 40017, "AIX {ssha1}"),
    (re.compile(r"^\{ssha256\}"), "aix-ssha256", 40015, "AIX {ssha256}"),
    (re.compile(r"^\{ssha512\}"), "aix-ssha512", 40016, "AIX {ssha512}"),
    (re.compile(r"^\{CRAM-MD5\}"), "dovecot-cram", 16400, "Dovecot CRAM-MD5 {CRAM-MD5}"),
    (re.compile(r"^\{PBKDF2_SHA256\}"), "redhat-ds", 40025, "RedHat 389-DS LDAP {PBKDF2_SHA256}"),
    (re.compile(r"^\{PKCS5S2\}"), "atlassian", 40033, "Atlassian {PKCS5S2}（PBKDF2-HMAC-SHA1）"),
    (re.compile(r"^\{x-issha,"), "sap-issha1", 40023, "SAP CODVN H iSSHA-1 {x-issha,"),
    (re.compile(r"^\{x-isSHA256,"), "sap-issha256", 40081, "SAP iSSHA-256 {x-isSHA256,"),
    (re.compile(r"^\{x-isSHA384,"), "sap-issha384", 40082, "SAP iSSHA-384 {x-isSHA384,"),
    (re.compile(r"^\{x-isSHA512,"), "sap-issa512", 40078, "SAP isSHA512 {x-isSHA512,"),

    # ---- Windows / Microsoft ----
    (re.compile(r"^\$DCC2\$"), "mscash2", 2100, "Domain Cached Credentials 2 (DCC2/MS Cache 2) $DCC2$"),
    (re.compile(r"^\$DPAPImk\$"), "dpapimk", 15300, "DPAPI masterkey（v1=15300/15310，v2=15900/15910）"),
    (re.compile(r"^\$WINHELLO\$"), "windows-hello", 28100, "Windows Hello PIN/Password $WINHELLO$"),
    (re.compile(r'^S:"Config Passphrase"'), "securecrt", 31400, 'SecureCRT MasterPassphrase v2 S:"Config Passphrase"='),
    (re.compile(r"^\$MSONLINEACCOUNT\$"), "ms-online", 33700, "Microsoft Online Account $MSONLINEACCOUNT$"),
    (re.compile(r"^v1;PPH1_MD4"), "azsync", 40037, "MS Azure Sync v1;PPH1_MD4,..."),
    (re.compile(r"^\$sccm\$"), "sccm", 40177, "MS ConfigMgr (SCCM) 媒体变量 $sccm$（AES-256=40178）"),
    (re.compile(r"^\$mozilla\$"), "mozilla", 26000, "Mozilla key3.db/key4.db $mozilla$（key4=26100/26150）"),
    (re.compile(r"^\$office\$"), "office", 9400, "MS Office $office$（2007=9400/2010=9500/2013=9600/2016表=25300）"),
    (re.compile(r"^\$oldoffice\$"), "oldoffice", 9700, "MS Office <=2003 $oldoffice$（MD5+RC4；SHA1+RC4=9800）"),

    # ---- 网络认证 / 目录协议 ----
    (re.compile(r"^\$krb5pa\$"), "krb5pa", 7500, "Kerberos 5 AS-REQ Pre-Auth $krb5pa$（etype 1/3/17/18/23）"),
    (re.compile(r"^\$krb5tgs\$"), "krb5tgs", 13100, "Kerberos 5 TGS-REP $krb5tgs$（etype 1/3/17/18/23）"),
    (re.compile(r"^\$krb5asrep\$"), "krb5asrep", 18200, "Kerberos 5 AS-REP $krb5asrep$"),
    (re.compile(r"^\$krb5db\$"), "krb5db", 28800, "Kerberos 5 DB $krb5db$（etype 17=28800/18=28900/1-3=38400）"),
    (re.compile(r"^[^:\n]*::[^:]+:[0-9a-fA-F]{40,}"), "netntlm", 5500, "NetNTLMv1 / v1+ESS（user::challenge:response）"),
    (re.compile(r"^[^:\n]+::[^:]+:[0-9a-fA-F]{16,}:[0-9a-fA-F]{16,}"), "netntlmv2", 5600, "NetNTLMv2（user::challenge:hash:blob）"),
    (re.compile(r"^WPA\*"), "eapol", 22000, "WPA PMKID+EAPOL WPA*（PMKID-PBKDF2/PMK=16800/16801）"),
    (re.compile(r"^SAE\*"), "sae", 49800, "WPA3-SAE SAE*"),
    (re.compile(r"^\$cram_md5\$"), "cram-md5", 10200, "CRAM-MD5 $cram_md5$"),
    (re.compile(r"^\$postgres\$"), "postgres", 11100, "PostgreSQL CRAM (MD5) $postgres$"),
    (re.compile(r"^\$mysqlna\$"), "mysqlna", 11200, "MySQL CRAM (SHA1) $mysqlna$"),
    (re.compile(r"^\$mongodb-scram\$"), "mongodb-scram", 24100, "MongoDB SCRAM-SHA-1 $mongodb-scram$（SHA-256=40053）"),
    (re.compile(r"^SCRAM-SHA-256\$"), "pg-scram", 40055, "PostgreSQL SCRAM-SHA-256"),
    (re.compile(r"^\$xmpp-scram\$"), "xmpp-scram", 40052, "XMPP SCRAM PBKDF2-SHA1 $xmpp-scram$"),
    (re.compile(r"^\$sip\$"), "sip", 11400, "SIP digest (MD5) $sip$"),
    (re.compile(r"^\$SNMPv3\$"), "snmpv3", 25000, "SNMPv3 $SNMPv3$（各 HMAC 变体 25100-27300）"),
    (re.compile(r"^\$tacacs-plus\$"), "tacacs", 16100, "TACACS+ $tacacs-plus$"),
    (re.compile(r"^\$sasl\$"), "sasl", 37600, "SASL DIGEST-MD5 $sasl$"),
    (re.compile(r"^\$apop\$"), "apop", 37601, "POP3 APOP $apop$"),
    (re.compile(r"^\$sqlanywhere17\$"), "sqlanywhere", 47100, "SAP SQL Anywhere 17 $sqlanywhere17$"),
    (re.compile(r"^\$mysqlsha2\$"), "mysqlsha2", 40006, "MySQL caching_sha2 fast-auth $mysqlsha2$"),
    (re.compile(r"^\$mysql\$A\$"), "mysqla", 7401, "MySQL $A$ (sha256crypt) $mysql$A$"),
    (re.compile(r"^\$netmd5\$"), "ospf", 40001, "OSPFv2/RIPv2 MD5 $netmd5$"),
    (re.compile(r"^\$h\$[0-9]\$"), "comware", 40002, "Huawei/H3C/HPE Comware $h$6$"),
    (re.compile(r"^\$o5logon\$"), "o5logon", 40008, "Oracle o5logon $o5logon$"),
    (re.compile(r"^uncrypt>"), "modx", 40007, "MODX Evolution (uncrypt) uncrypt>hash:id"),
    (re.compile(r"^\$sspr\$"), "netiq-sspr", 40057, "NetIQ/Adobe SSPR $sspr$（SHA1=40058、SHA256=40060、SHA512=40062）"),

    # ---- 密钥 / 证书 / SSH ----
    (re.compile(r"^\$sshng\$"), "sshng", 22911, "OpenSSH/RSA/DSA/EC 私钥 $sshng$（bcrypt-pbkdf=36800）"),
    (re.compile(r"^\$PEM\$"), "pem", 24410, "PKCS#8 私钥 $PEM$（SHA256=24420）"),
    (re.compile(r"^\$pkcs12\$"), "pkcs12", 24430, "PKCS#12 .pfx/.p12 $pkcs12$（SHA256=24440）"),
    (re.compile(r"^\$jksprivk\$"), "jks", 15500, "JKS Java Key Store 私钥 $jksprivk$"),
    (re.compile(r"^\$ppk\$"), "ppk", 37800, "PuTTY 私钥 (PPK) $ppk$（v3=37801）"),
    (re.compile(r"^gAAAAA[A-Za-z0-9_=-]{20,}$"), "fernet", 40083, "Python Fernet 令牌 gAAAAA...（base64url，可含 = 填充）"),
    (re.compile(r"^\$pbkdf2"), "passlib", 40042, "Python passlib/NetIQ pbkdf2 $pbkdf2-*（sha512=40042/sha256=40043/sha1=40044）"),
    (re.compile(r"^pbkdf2\([0-9]+,[0-9]+,sha[0-9]+\)\$"), "web2py", 40050, "Web2py pbkdf2(iter,len,hash)$salt$hash"),
    (re.compile(r"^sha256:[0-9]+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$"), "pbkdf2-sha256", 40024, "PBKDF2-HMAC-SHA256 sha256:iter:salt:hash"),
    (re.compile(r"^sha512:[0-9]+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$"), "pbkdf2-sha512", 40034, "PBKDF2-HMAC-SHA512（utf16le=36600）"),
    (re.compile(r"^sha1:[0-9]+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$"), "pbkdf2-sha1", 40032, "PBKDF2-HMAC-SHA1"),
    (re.compile(r"^md5:[0-9]+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$"), "pbkdf2-md5", 40031, "PBKDF2-HMAC-MD5"),

    # ---- 磁盘 / 卷 / 全盘加密 ----
    (re.compile(r"^\$bitlocker\$"), "bitlocker", 22100, "BitLocker $bitlocker$"),
    (re.compile(r"^\$fvde\$"), "fvde", 16700, "FileVault 2 $fvde$1$（APFS $fvde$2$=18300）"),
    (re.compile(r"^\$truecrypt\$"), "truecrypt", 29311, "TrueCrypt $truecrypt$（legacy=6211-6243）"),
    (re.compile(r"^\$veracrypt\$"), "veracrypt", 29400, "VeraCrypt $veracrypt$（legacy=13711-13783）"),
    (re.compile(r"^\$diskcryptor\$"), "diskcryptor", 20011, "DiskCryptor $diskcryptor$"),
    (re.compile(r"^\$geli\$"), "geli", 38700, "FreeBSD GELI $geli$"),
    (re.compile(r"^\$openbsd-softraid\$"), "openbsd-softraid", 38800, "OpenBSD softraid FDE（bcrypt-pbkdf=38810）"),
    (re.compile(r"^\$vbk\$"), "vbk", 31200, "Veeam VBK $vbk$"),
    (re.compile(r"^\$vmx\$"), "vmx", 27400, "VMware VMX $vmx$"),
    (re.compile(r"^\$vbox\$"), "vbox", 27500, "VirtualBox $vbox$（AES-256=27600）"),
    (re.compile(r"^\$uido\$"), "uido", 26500, "iPhone passcode (UID+System Keybag) $uido$"),
    (re.compile(r"^\$fscrypt\$"), "fscrypt", 38900, "Google fscrypt (Argon2id) $fscrypt$"),
    (re.compile(r"^\$androidfde\$"), "androidfde", 44000, "Android FDE scrypt $androidfde$（>=5.0 keymaster=44100）"),
    (re.compile(r"^\$fde\$"), "androidfde-legacy", 8800, "Android FDE <=4.3 $fde$"),
    (re.compile(r"^\$encfs\$"), "encfs", 2200, "EncFS (AES) $encfs$"),
    (re.compile(r"^\$ecryptfs\$"), "ecryptfs", 12200, "eCryptfs $ecryptfs$"),
    (re.compile(r"^\$bcve\$"), "bcve", 23900, "BestCrypt v3 卷加密 $bcve$（v4=24000）"),
    (re.compile(r"^\$BestCrypt\$"), "bestcrypt", 37900, "BestCrypt 容器 .jbc $BestCrypt$（SHA-512=37902 等）"),
    (re.compile(r"^\$luks\$"), "luks", None, "LUKS（strx/john $luks$ 行；hashcat 为文件型 14600/29511+）"),

    # ---- 压缩包 / 加密容器 ----
    (re.compile(r"^\$7z\$"), "7z", 11600, "7-Zip $7z$"),
    (re.compile(r"^\$RAR3\$"), "rar3", 12500, "RAR3 $RAR3$（hp=12500，p 压缩=23700/23800）"),
    (re.compile(r"^\$rar5\$"), "rar5", 13000, "RAR5 $rar5$"),
    (re.compile(r"^\$zip2\$"), "zip2", 13600, "WinZip AES $zip2$"),
    (re.compile(r"^\$zip3\$"), "zip3", 23001, "SecureZIP AES $zip3$（192=23002/256=23003）"),
    (re.compile(r"^\$pkzip2\$"), "pkzip", 17200, "PKZIP $pkzip2$（流式=17240，主密钥=20500）"),
    (re.compile(r"^\$pkzip-stream\$"), "pkzip-stream", 17240, "PKZIP 流式 $pkzip-stream$"),
    (re.compile(r"^\$pkzip\$"), "pkzip-john", 17200, "PKZIP（strx/john $pkzip$ 行）"),
    (re.compile(r"^\$aescrypt\$"), "aescrypt", 22400, "AES Crypt $aescrypt$"),
    (re.compile(r"^\$gocryptfs\$"), "gocryptfs", 37200, "gocryptfs $gocryptfs$"),
    (re.compile(r"^\$restic\$"), "restic", 47300, "restic 仓库 $restic$"),
    (re.compile(r"^\$borg\$"), "borg", 47400, "BorgBackup $borg$"),
    (re.compile(r"^\$cryptomator\$"), "cryptomator", 47600, "Cryptomator 保险库 $cryptomator$"),
    (re.compile(r"^\$age\$"), "age", 47800, "age 加密文件 $age$"),
    (re.compile(r"^\$innosetup\$"), "innosetup", 48800, "Inno Setup 6.4+ $innosetup$"),
    (re.compile(r"^\$aea\$"), "aea", 49700, "Apple Encrypted Archive $aea$"),
    (re.compile(r"^\$rc4\$"), "rc4", 33500, "DropN RC4 $rc4$（72=33501/104=33502）"),
    (re.compile(r"^\$dmg\$"), "dmg", 38300, "Apple DMG $dmg$（encrcdsa v2=38300/38301，cdsaencr v1=38302）"),

    # ---- 密码管理器 / 凭据库 / 加密货币钱包 ----
    (re.compile(r"^\$keepass\$"), "keepass", 13400, "KeePass（KDBX v2/v3=13400，keyfile=29700，v4=34300/34301）"),
    (re.compile(r"^\$bitwarden"), "bitwarden", 23400, "Bitwarden $bitwarden*$（server=23410/23411，PIN=23420-23423）"),
    (re.compile(r"^\$keychain\$"), "keychain", 23100, "Apple Keychain $keychain$"),
    (re.compile(r"^\$kwallet\$"), "kwallet", 36400, "KDE KWallet $kwallet$（<4.13=36410）"),
    (re.compile(r"^\$keyring\$"), "keyring", 36420, "GNOME Keyring $keyring$"),
    (re.compile(r"^\$axcrypt\$"), "axcrypt", 13200, "AxCrypt（v1=13200，v2 AES-128/256=23500/23600）"),
    (re.compile(r"^\$axcrypt_sha1\$"), "axcrypt-sha1", 13300, "AxCrypt in-memory SHA1 $axcrypt_sha1$"),
    (re.compile(r"^\$ASN\$"), "asn", 16200, "Apple Secure Notes $ASN$"),
    (re.compile(r"^\$ansible\$"), "ansible", 16900, "Ansible Vault $ansible$"),
    (re.compile(r"^\$ab\$"), "androidbackup", 18900, "Android Backup $ab$"),
    (re.compile(r"^\$blockchain\$"), "blockchain", 12700, "Blockchain 钱包 $blockchain$（v2=15200，legacy=34700）"),
    (re.compile(r"^\$mobilekeychain\$"), "1password-mobile", 31800, "1Password mobilekeychain (1P8) $mobilekeychain$"),
    (re.compile(r"^[0-9]{1,7}:[0-9a-fA-F]{16}:[0-9a-fA-F]{32,}$"), "1password-agile", 6600, "1Password agilekeychain iter:salt:..."),
    (re.compile(r"^[0-9a-fA-F]{32}:[0-9]+:[^:@\s]+@[^:\s]+:[0-9a-fA-F]{8,}$"), "lastpass", 6800, "LastPass 32hex:iter:email:..."),
    (re.compile(r"^\$aegis\$"), "aegis", 47900, "Aegis Authenticator $aegis$"),
    (re.compile(r"^\$2fas\$"), "2fas", 48000, "2FAS Authenticator $2fas$"),
    (re.compile(r"^\$andotp\$"), "andotp", 48500, "andOTP 备份 $andotp$"),
    (re.compile(r"^\$threema"), "threema", 49000, "Threema（ID 备份=49000，Safe=49200）"),
    (re.compile(r"^\$joplin\$"), "joplin", 48700, "Joplin E2EE 主密钥 $joplin$"),
    (re.compile(r"^\$filezilla\$"), "filezilla", 48300, "FileZilla Client 主密码 $filezilla$"),
    (re.compile(r"^\$winscp\$"), "winscp", 48400, "WinSCP 主密码 $winscp$"),
    (re.compile(r"^\$mremoteng\$"), "mremoteng", 47700, "mRemoteNG 连接文件 $mremoteng$"),
    (re.compile(r"^\$kopia\$"), "kopia", 48100, "Kopia 仓库 $kopia$"),
    (re.compile(r"^\$standardnotes\$"), "standardnotes", 49100, "Standard Notes 004 根密钥 $standardnotes$"),
    (re.compile(r"^\$picocrypt\$"), "picocrypt", 49600, "Picocrypt $picocrypt$"),
    (re.compile(r"^\$rclone\$"), "rclone", 47500, "rclone 配置 $rclone$"),
    (re.compile(r"^\$evernote\$"), "evernote", 48900, "Evernote 加密笔记 $evernote$"),
    (re.compile(r"^\$signalbackup\$"), "signalbackup", 49400, "Signal Android 备份 $signalbackup$"),
    (re.compile(r"^\$wire\$"), "wire", 49300, "Wire 备份 $wire$"),
    (re.compile(r"^\$dashlane-argon2d\$"), "dashlane-argon2d", 49500, "Dashlane (Argon2d) $dashlane-argon2d$"),
    (re.compile(r"^\$dashlane\$"), "dashlane", 34900, "Dashlane (legacy) $dashlane$"),
    (re.compile(r"^\$pwsafe\$"), "pwsafe", None, "Password Safe（strx/john $pwsafe$ 行；hashcat 无内联模式）"),
    (re.compile(r"^\$monero\$"), "monero", 45500, "Monero 钱包 $monero$"),
    (re.compile(r"^\$subwallet\$"), "subwallet", 45600, "SubWallet / polkadot-js $subwallet$"),
    (re.compile(r"^\$jaxx\$"), "jaxx", 45700, "Jaxx Liberty $jaxx$"),
    (re.compile(r"^\$brave\$"), "brave", 45800, "Brave 钱包 $brave$"),
    (re.compile(r"^\$sparrow\$"), "sparrow", 45900, "Sparrow 钱包 $sparrow$"),
    (re.compile(r"^\$phantom\$"), "phantom", 46000, "Phantom 钱包 $phantom$（PBKDF2=46001）"),
    (re.compile(r"^\$sbv1\$"), "lace", 46002, "Lace 钱包 $sbv1$"),
    (re.compile(r"^\$emip3\$"), "emip3", 46003, "Cardano EMIP-003 钱包 $emip3$"),
    (re.compile(r"^\$sollet\$"), "sollet", 44200, "Sollet 钱包 $sollet$"),
    (re.compile(r"^\$tezos\$"), "tezos", 44500, "Tezos 预售钱包 $tezos$"),
    (re.compile(r"^ETERNL:"), "cardano-eternl", 37700, "Cardano Eternl 钱包 ETERNL:..."),
    (re.compile(r"^\$cardano\$"), "cardano", 36700, "Cardano Daedalus (Byron) $cardano$"),
    (re.compile(r"^EXODUS:"), "exodus", 28200, "Exodus 桌面钱包 EXODUS:..."),
    (re.compile(r"^\$metamask"), "metamask", 26600, "MetaMask（mobile=31900，short=26610/37240）"),
    (re.compile(r"^\$tronlink\$"), "tronlink", 30800, "TronLink 钱包 $tronlink$"),
    (re.compile(r"^\$dogechain\$"), "dogechain", 32500, "Dogechain.info 钱包 $dogechain$（AES-GCM=32501）"),
    (re.compile(r"^\$bisq\$"), "bisq", 29800, "Bisq 钱包 $bisq$"),
    (re.compile(r"^\$multibit\$"), "multibit", 22500, "MultiBit（HD scrypt=22700，.wallet=27700）"),
    (re.compile(r"^\$copay\$"), "copay", 37230, "Copay 钱包备份 $copay$"),
    (re.compile(r"^\$bitgo\$"), "bitgo", 37231, "BitGo 钱包密钥 $bitgo$"),
    (re.compile(r"^\$blockio\$"), "blockio", 37232, "Block.io 钱包密钥 $blockio$"),
    (re.compile(r"^\$ethereum\$"), "ethereum", 15600, "Ethereum 钱包 $ethereum$（scrypt=15700，预售=16300）"),
    (re.compile(r"^\$stellar\$"), "stellar", 25500, "Stargazer/Stellar 钱包 $stellar$"),
    (re.compile(r"^\$telegram\$"), "telegram", 22301, "Telegram（移动=22301，桌面=22600/>=24500）"),
    (re.compile(r"^\$electrum\$"), "electrum", 16600, "Electrum 钱包 $electrum$（salt4=21700/5=21800）"),
    (re.compile(r"^\$kgb\$"), "kremlin", 32700, "Kremlin Encrypt 3.0 $kgb$"),
    (re.compile(r"^P!AgD"), "mega", 33400, "mega.nz 密码保护链接 P!AgD..."),
    (re.compile(r"^\$bfe\$"), "bfe", 44800, "bcrypt 文件加密 (.bfe) $bfe$"),

    # ---- 文档 / 令牌 / 其它独特格式 ----
    (re.compile(r"^\$pdf\$"), "pdf", 10400, "PDF $pdf$（1.4-1.6=10500，1.7L3=10600，1.7L8=10700）"),
    (re.compile(r"^\$odf\$"), "odf", 18400, "OpenDocument ODF $odf$（1.1=18600，wholesale=18410）"),
    (re.compile(r"^\$iwork\$"), "iwork", 23300, "Apple iWork $iwork$"),
    (re.compile(r"^\$itunes_backup\$"), "itunes", 14700, "iTunes 备份 $itunes_backup$（>=10.0=14800）"),
    (re.compile(r"^\$solarwinds\$"), "solarwinds", 21500, "SolarWinds Orion $solarwinds$（v2=21501）"),
    (re.compile(r"^\$AWS-Sig-v4\$"), "aws-sig-v4", 28700, "Amazon AWS Signature V4 $AWS-Sig-v4$"),
    (re.compile(r"^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$"), "jwt", 16500, "JWT (JSON Web Token) / Flask 会话 cookie：eyJ<head>.<payload>.<sig>（Flask=40056）"),
    (re.compile(r"^mojolicious=eyJ"), "mojolicious", 16501, "Perl Mojolicious 会话 cookie mojolicious=eyJ..."),
    (re.compile(r"^SQLCIPHER\*"), "sqlcipher", 24600, "SQLCipher SQLCIPHER*..."),
    (re.compile(r"^\$radmin3\$"), "radmin3", 29200, "Radmin3 $radmin3$"),
    (re.compile(r"^\$knx-ip-secure-device-authentication-code\$"), "knx", 25900, "KNX IP Secure 设备认证码"),
    (re.compile(r"^\$iclass"), "iclass", 36900, "iClass（standard=36900，legacy=36901）"),
    (re.compile(r"^\$mfulc\$"), "mfulc", 37000, "MIFARE Ultralight C 3DES $mfulc$"),
    (re.compile(r"^\$osdp"), "osdp", 47000, "OSDP Secure Channel（SCBK=47000，MK=47001）"),
    (re.compile(r"^\$wdsec\$"), "wdsec", 47200, "WD Security (JMS538S 等桥) $wdsec$"),
    (re.compile(r"^\$mikrotik\$"), "mikrotik", 38000, "Mikrotik RouterOS EC-SRP5 $mikrotik$"),
    (re.compile(r"^\$14\$"), "cisco14", 38200, "Cisco-IOS $14$ (MD5 Type 5 + scrypt)"),
    (re.compile(r"^\$9\$"), "cisco9", 9300, "Cisco-IOS $9$ (scrypt)"),
    (re.compile(r"^\$8\$"), "cisco8", 40021, "Cisco-IOS $8$ (PBKDF2-SHA256)"),
    (re.compile(r"^\$sntp-ms\$"), "sntp", 31300, "MS SNTP $sntp-ms$"),
    (re.compile(r"^\$chacha20\$"), "chacha20", 15400, "ChaCha20 $chacha20$"),

    # ---- 其它独特前缀（对照 example_hashes 补遗；同前缀族变体在 note 中标注模式号）----
    (re.compile(r"^\$BLAKE2\$"), "blake2", 600, "BLAKE2 $BLAKE2$（b-512=600，加盐=610/620，s-256=31000，b-256=34800/34810/34820）"),
    (re.compile(r"^\$openssl\$"), "openssl", 2300, "OpenSSL enc（EVP_BytesToKey）$openssl$"),
    (re.compile(r"^\$openssl-pbkdf2\$"), "openssl-pbkdf2", 2310, "OpenSSL enc（PBKDF2-HMAC-SHA256）$openssl-pbkdf2$"),
    (re.compile(r"^\$episerver\$"), "episerver", 141, "Episerver CMS $episerver$（.NET4=1441）"),
    (re.compile(r"^\$gost12512hash\$"), "gost12512", 35600, "gost12512crypt $gost12512hash$salt$hash"),
    (re.compile(r"^\$racf\$"), "racf", 8500, "IBM RACF $racf$"),
    (re.compile(r"^\$racf-kdfaes\$"), "racf-kdfaes", 14200, "RACF KDFAES $racf-kdfaes$（passphrase=37500）"),
    (re.compile(r"^\$as400\$"), "as400", 8501, "IBM AS/400 $as400$（DES=8501，SSHA1=35200）"),
    (re.compile(r"^\$bitcoin\$"), "bitcoin", 11300, "Bitcoin/Litecoin wallet.dat $bitcoin$"),
    (re.compile(r"^\$xchain\$"), "xchain", 15800, "xchain-crypto Keystore（THORChain/THORSwap）$xchain$"),
    (re.compile(r"^\$gpg\$"), "gpg", 17010, "GPG（AES/CAST5 × SHA-1/256/512）$gpg$（17010-17080）"),
    (re.compile(r"^\$teamspeak\$"), "teamspeak", 28300, "Teamspeak 3 频道哈希 $teamspeak$"),
    (re.compile(r"^\$encdv-pbkdf2\$"), "encdv", 29910, "ENCsecurity Datavault（PBKDF2）$encdv-pbkdf2$（keychain=29920）"),
    (re.compile(r"^\$encdv\$"), "encdv-md5", 29930, "ENCsecurity Datavault（MD5）$encdv$（keychain=29940）"),
    (re.compile(r"^\$hashids\$"), "hashids", 35900, "Hashids（salt search）$hashids$"),
    (re.compile(r"^\$matrix-ssss\$"), "matrix-ssss", 48200, "Matrix Secret Storage 口令 $matrix-ssss$"),
    (re.compile(r"^\$megolm\$"), "megolm", 48600, "Matrix Megolm 密钥导出 $megolm$"),

    # ---- 定长 hex（泛型裸摘要：多候选，需结合上下文）----
    (re.compile(r"^[0-9a-fA-F]{32}$"), "raw-md5", 0, "MD5 / NTLM / LM（32位hex，需结合上下文）"),
    (re.compile(r"^[0-9a-fA-F]{40}$"), "raw-sha1", 100, "SHA-1"),
    (re.compile(r"^[0-9a-fA-F]{64}$"), "raw-sha256", 1400, "SHA-256"),
    (re.compile(r"^[0-9a-fA-F]{128}$"), "raw-sha512", 1700, "SHA-512"),
    (re.compile(r"^[0-9a-fA-F]{96}$"), "raw-sha384", 10800, "SHA-384"),
    (re.compile(r"^[0-9a-fA-F]{56}$"), "raw-sha224", 1300, "SHA-224"),

    # ---- 常见带前缀/分隔 ----
    (re.compile(r"^[0-9a-fA-F]{4}:[0-9a-fA-F]{32}$"), "lm", 3000, "LM hash (hash:challenge 形态之一)"),
    (re.compile(r"^\$dyn_[0-9a-fA-F]{32}"), "dynamic", 0, "动态格式"),
    (re.compile(r"^[0-9a-fA-F]{16}:[0-9a-fA-F]{16}$"), "ntlm", 1000, "NTLM (两段)"),
    (re.compile(r"^\{SSHA\}[A-Za-z0-9+/=]+$"), "openldap", 111, "OpenLDAP/Netscape {SSHA}（SSHA-1 Base64）"),
    (re.compile(r"^\{SHA\}[A-Za-z0-9+/=]+$"), "nsldap", 101, "Apache/Netscape {SHA}（SHA-1 Base64）"),
]

# LM/NTLM 判别辅助：纯 32hex 时给出多候选
_MULTI_CANDIDATES_32HEX = ["raw-md5", "ntlm", "lm", "raw-md5($pass.$salt)"]


@dataclass
class HashGuess:
    pattern: str          # 命中的规则描述
    john_format: str      # john --format 名称
    hashcat_mode: Optional[int]
    note: str = ""

    def to_dict(self):
        return {"pattern": self.pattern, "john_format": self.john_format,
                "hashcat_mode": self.hashcat_mode, "note": self.note}


def identify_hash(s: str) -> List[HashGuess]:
    """返回该字符串可能的 hash 类型候选（可能多个）。"""
    s = s.strip()
    if not s:
        return []
    guesses: List[HashGuess] = []
    for rx, jf, hc, note in HASH_RULES:
        if rx.search(s):
            guesses.append(HashGuess(pattern=rx.pattern, john_format=jf,
                                     hashcat_mode=hc, note=note))
    # 32hex 特别提示多候选
    if re.fullmatch(r"[0-9a-fA-F]{32}", s):
        guesses.append(HashGuess(pattern="32-hex(ambiguous)", john_format="ntlm",
                                 hashcat_mode=1000,
                                 note="32位hex：也可能是 md5/lm，建议结合上下文"))
    # 去重（按 john_format）
    seen = set()
    uniq = []
    for g in guesses:
        if g.john_format not in seen:
            seen.add(g.john_format)
            uniq.append(g)
    return uniq


def make_john_line(user: Optional[str], hashval: str, salt: Optional[str] = None,
                   extra: Optional[str] = None) -> str:
    """拼一个 john 输入行。user 为空则只输出 hash。"""
    parts = []
    if user:
        parts.append(user)
    h = hashval
    if salt:
        h = f"{h}${salt}" if "$" not in hashval[:2] else hashval
    if extra:
        h = f"{h}:{extra}"
    line = h if not user else f"{user}:{h}"
    return line


def is_probably_hash(s: str) -> bool:
    return bool(identify_hash(s))
