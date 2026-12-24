'use strict';

// 记录 Schannel/BCrypt 密钥导入地址，并抓取 TLS 记录密文用于验证。
// 密钥字节和 TLS 密文写入本次结果目录的 evidence.json，页面只显示地址与验证结果。
const seenModules = {};
let sequence = 0;
let recordSequence = 0;
const MAX_RECORD_SAMPLES = 12;
const MAX_RECORD_BYTES = 4096;
const recordCounts = { BCryptEncrypt: 0, BCryptDecrypt: 0 };

function toHex(buffer) {
  return Array.from(new Uint8Array(buffer)).map(value => value.toString(16).padStart(2, '0')).join('');
}

function readHex(pointer, length) {
  if (!pointer || pointer.isNull() || length <= 0) {
    return null;
  }
  try {
    return toHex(pointer.readByteArray(length));
  } catch (error) {
    return null;
  }
}

// 读取 BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO，只处理 TLS 1.3 AES-GCM 的 12 字节 nonce / 16 字节 tag。
function readAuthInfo(pointer, includeTag) {
  if (!pointer || pointer.isNull()) {
    return null;
  }
  try {
    const cbSize = pointer.readU32();
    if (cbSize < 56) {
      return null;
    }
    const noncePointer = pointer.add(8).readPointer();
    const nonceLength = pointer.add(16).readU32();
    const aadPointer = pointer.add(24).readPointer();
    const aadLength = pointer.add(32).readU32();
    const tagPointer = pointer.add(40).readPointer();
    const tagLength = pointer.add(48).readU32();
    if (nonceLength !== 12 || tagLength !== 16 || aadLength <= 0 || aadLength > 32) {
      return null;
    }
    if (noncePointer.isNull() || aadPointer.isNull() || tagPointer.isNull()) {
      return null;
    }
    const nonceHex = readHex(noncePointer, nonceLength);
    const aadHex = readHex(aadPointer, aadLength);
    if (!nonceHex || !aadHex) {
      return null;
    }
    let tagHex = null;
    if (includeTag) {
      tagHex = readHex(tagPointer, tagLength);
      if (!tagHex) {
        return null;
      }
    }
    return {
      nonce_hex: nonceHex,
      aad_hex: aadHex,
      tag_hex: tagHex,
      tag_pointer: tagPointer,
      tag_length: tagLength,
    };
  } catch (error) {
    return null;
  }
}

function moduleNameOf(address) {
  const module = Process.findModuleByAddress(address);
  if (!module) {
    return 'unknown';
  }
  return module.name;
}

function stackInfo(context) {
  let frames = Thread.backtrace(context, Backtracer.ACCURATE);
  if (!frames || frames.length === 0) {
    frames = Thread.backtrace(context, Backtracer.FUZZY);
  }
  const names = [];
  for (let index = 0; index < frames.length; index++) {
    names.push(moduleNameOf(frames[index]));
  }
  return { frames: frames || [], names: names };
}

function hasModule(names, target) {
  for (let index = 0; index < names.length; index++) {
    if (String(names[index]).toLowerCase() === target) {
      return true;
    }
  }
  return false;
}

function callerInfo(info) {
  for (let index = 0; index < info.names.length; index++) {
    const name = String(info.names[index]).toLowerCase();
    if (name === 'schannel.dll') {
      const address = info.frames[index];
      const module = Process.findModuleByAddress(address);
      return {
        module: 'schannel.dll',
        module_base: module ? module.base.toString() : null,
        caller_address: address.toString(),
      };
    }
  }
  return { module: null, module_base: null, caller_address: info.frames.length ? info.frames[0].toString() : null };
}

function sendKey(api, address, size, info, extra) {
  const caller = callerInfo(info);
  const record = {
    type: 'key',
    api: api,
    sequence: ++sequence,
    address: address.toString(),
    size: size,
    module: caller.module,
    module_base: caller.module_base,
    caller_address: caller.caller_address,
    call_stack_modules: info.names.slice(0, 14),
    thread_id: Process.getCurrentThreadId(),
    captured_at: new Date().toISOString(),
  };
  if (extra) {
    for (const key in extra) {
      record[key] = extra[key];
    }
  }
  send(record);
}

// 解析 BCRYPT_KEY_DATA_BLOB（TLS 会话对称密钥）：
// 12 字节头 + 4 字节算法名长度（大端）+ UTF-16 算法名 + 剩余为密钥字节。
// 这里只读取头部与长度字段，不读取密钥内容。
function keyDataFromBlob(pointer, blobSize) {
  try {
    const header = new Uint8Array(pointer.readByteArray(12));
    const magic = header[0] | (header[1] << 8) | (header[2] << 16) | (header[3] << 24);
    const keyDataSize = header[8] | (header[9] << 8) | (header[10] << 16) | (header[11] << 24);
    if (magic !== 0x4d42444b || keyDataSize < 4 || 12 + keyDataSize > blobSize) {
      return null;
    }
    const prefix = new Uint8Array(pointer.add(12).readByteArray(4));
    const nameBytes = (prefix[0] << 24) | (prefix[1] << 16) | (prefix[2] << 8) | prefix[3];
    if (nameBytes <= 0 || nameBytes > keyDataSize - 4) {
      return null;
    }
    const keyOffset = 12 + 4 + nameBytes;
    const keySize = keyDataSize - 4 - nameBytes;
    if (keySize <= 0 || keySize > 64) {
      return null;
    }
    return {
      key_data_pointer: pointer.add(keyOffset),
      key_data_size: keySize,
    };
  } catch (error) {
    return null;
  }
}

function hookBcrypt(module) {
  const names = ['BCryptGenerateSymmetricKey', 'BCryptDeriveKey', 'BCryptImportKey'];
  for (const exportName of names) {
    let address = null;
    try {
      address = module.getExportByName(exportName);
    } catch (error) {
      address = null;
    }
    if (!address) {
      continue;
    }
    Interceptor.attach(address, {
      onEnter(args) {
        const info = stackInfo(this.context);
        if (!hasModule(info.names, 'schannel.dll')) {
          return;
        }
        if (exportName === 'BCryptGenerateSymmetricKey') {
          const size = args[5].toInt32();
          if (size <= 0 || size > 64) {
            return;
          }
          sendKey(exportName, args[4], size, info, {
            key_object_address: args[2].toString(),
            key_object_size: args[3].toInt32(),
          });
        } else if (exportName === 'BCryptDeriveKey') {
          const size = args[4].toInt32();
          if (size <= 0 || size > 64) {
            return;
          }
          sendKey(exportName, args[3], size, info, null);
        } else if (exportName === 'BCryptImportKey') {
          const size = args[7].toInt32();
          if (size <= 0 || size > 4096) {
            return;
          }
          let blobType = null;
          try {
            blobType = args[2].readUtf16String();
          } catch (error) {
            blobType = null;
          }
          if (blobType !== 'KeyDataBlob') {
            return;
          }
          const blobPointer = args[6];
          const keyData = keyDataFromBlob(blobPointer, size);
          if (!keyData) {
            return;
          }
          const secretHex = readHex(keyData.key_data_pointer, keyData.key_data_size);
          sendKey(exportName, keyData.key_data_pointer, keyData.key_data_size, info, {
            blob_type: blobType,
            blob_address: blobPointer.toString(),
            blob_size: size,
            key_data_address: keyData.key_data_pointer.toString(),
            key_data_size: keyData.key_data_size,
            secret_hex: secretHex,
          });
        }
      },
    });
  }
  hookTlsRecords(module);
}

// 抓取 Schannel 实际交给 BCryptEncrypt/BCryptDecrypt 的 TLS 记录密文与 AEAD 参数，
// 供分析结束后用地址处密钥离线复核解密。数量和数据量都有上限，避免结果过大。
function hookTlsRecords(module) {
  const apis = ['BCryptEncrypt', 'BCryptDecrypt'];
  for (const api of apis) {
    let address = null;
    try {
      address = module.getExportByName(api);
    } catch (error) {
      address = null;
    }
    if (!address) {
      continue;
    }
    Interceptor.attach(address, {
      onEnter(args) {
        if (recordCounts[api] >= MAX_RECORD_SAMPLES) {
          return;
        }
        if (args[3].isNull()) {
          return;
        }
        const length = args[2].toInt32();
        if (length <= 0 || length > MAX_RECORD_BYTES) {
          return;
        }
        const stack = stackInfo(this.context);
        if (!hasModule(stack.names, 'schannel.dll')) {
          return;
        }
        const info = readAuthInfo(args[3], api === 'BCryptDecrypt');
        if (!info) {
          return;
        }
        this.api = api;
        this.keyHandle = args[0].toString();
        this.length = length;
        this.info = info;
        this.inputPointer = args[1];
        this.outputPointer = args[6];
        if (api === 'BCryptDecrypt') {
          this.ciphertext = readHex(this.inputPointer, length);
          if (!this.ciphertext) {
            return;
          }
        }
        this.wanted = true;
      },
      onLeave(retval) {
        if (!this.wanted || retval.toInt32() !== 0) {
          return;
        }
        let tagHex = this.info.tag_hex;
        let ciphertext = this.ciphertext;
        if (this.api === 'BCryptEncrypt') {
          tagHex = readHex(this.info.tag_pointer, this.info.tag_length);
          ciphertext = readHex(this.outputPointer, this.length);
        }
        if (!tagHex || !ciphertext) {
          return;
        }
        recordCounts[this.api] += 1;
        send({
          type: 'record',
          sequence: ++recordSequence,
          api: this.api,
          handle: this.keyHandle,
          nonce_hex: this.info.nonce_hex,
          aad_hex: this.info.aad_hex,
          tag_hex: tagHex,
          ciphertext_hex: ciphertext,
          size: this.length,
          thread_id: Process.getCurrentThreadId(),
          captured_at: new Date().toISOString(),
        });
      },
    });
  }
}

function hookWinhttp(module) {
  const connect = module.findExportByName('WinHttpConnect');
  if (connect) {
    Interceptor.attach(connect, {
      onEnter(args) {
        let host = null;
        try {
          host = args[1].readUtf16String();
        } catch (error) {
          host = null;
        }
        send({
          type: 'target',
          api: 'WinHttpConnect',
          host: host,
          port: args[2].toInt32(),
          thread_id: Process.getCurrentThreadId(),
          captured_at: new Date().toISOString(),
        });
      },
    });
  }
  const openRequest = module.findExportByName('WinHttpOpenRequest');
  if (openRequest) {
    Interceptor.attach(openRequest, {
      onEnter(args) {
        let verb = null;
        let object = null;
        try {
          verb = args[1].readUtf16String();
        } catch (error) {
          verb = null;
        }
        try {
          object = args[2].readUtf16String();
        } catch (error) {
          object = null;
        }
        send({
          type: 'target',
          api: 'WinHttpOpenRequest',
          verb: verb,
          object: object,
          flags: args[6].toUInt32(),
          secure: (args[6].toUInt32() & 0x800000) !== 0,
          thread_id: Process.getCurrentThreadId(),
          captured_at: new Date().toISOString(),
        });
      },
    });
  }
}

function hookModule(module) {
  const name = String(module.name).toLowerCase();
  if (seenModules[name]) {
    return;
  }
  seenModules[name] = true;
  if (name === 'bcrypt.dll') {
    hookBcrypt(module);
  } else if (name === 'winhttp.dll') {
    hookWinhttp(module);
  }
}

function hookAll() {
  const loaded = Process.enumerateModules();
  for (let index = 0; index < loaded.length; index++) {
    hookModule(loaded[index]);
  }
}

try {
  Process.attachModuleObserver({
    onAdded(module) {
      hookModule(module);
    },
    onRemoved(module) {
      // 模块卸载后不重复挂钩；进程内重新加载时 Frida 会再次触发 onAdded。
      delete seenModules[String(module.name).toLowerCase()];
    },
  });
} catch (error) {
  send({ type: 'error', description: 'attachModuleObserver 失败：' + String(error) });
}

hookAll();
send({ type: 'ready' });
