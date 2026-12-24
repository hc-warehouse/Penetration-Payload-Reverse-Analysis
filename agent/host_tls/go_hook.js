'use strict';

// Go crypto/tls 采集：Hook writeKeyLog 记录 traffic secret 的地址和标签，
// Hook Conn.write / halfConn.decrypt 记录 TLS 1.3 加密记录供离线验证。
// CONFIG 由 Python 在加载前注入，包含主模块名和三个函数的 RVA。
const CONFIG = __GO_TLS_CONFIG__;
const MAX_RECORD_BYTES = 17000;

let keySequence = 0;
let recordSequence = 0;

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

function findMainModule() {
  const modules = Process.enumerateModules();
  let selected = modules.length > 0 ? modules[0] : null;
  for (let index = 0; index < modules.length; index++) {
    if (modules[index].name === CONFIG.moduleName) {
      selected = modules[index];
      break;
    }
  }
  if (!selected) {
    throw new Error('找不到主模块：' + CONFIG.moduleName);
  }
  return selected;
}

function directionOfLabel(label) {
  if (label === 'CLIENT_HANDSHAKE_TRAFFIC_SECRET' || label === 'CLIENT_TRAFFIC_SECRET_0') {
    return 'client_to_server';
  }
  if (label === 'SERVER_HANDSHAKE_TRAFFIC_SECRET' || label === 'SERVER_TRAFFIC_SECRET_0') {
    return 'server_to_client';
  }
  return 'unknown';
}

function captureRecord(direction, api, pointer, length) {
  if (recordSequence >= CONFIG.maxRecords || length < 5 || length > MAX_RECORD_BYTES) {
    return;
  }
  try {
    // TLS 1.3 的加密握手/应用数据在记录层都使用 application_data(23)；
    // 明文 ClientHello/ServerHello/CCS 不参与密钥验证，直接跳过。
    if (pointer.readU8() !== 23) {
      return;
    }
    const declaredLength = (pointer.add(3).readU8() << 8) | pointer.add(4).readU8();
    if (declaredLength !== length - 5) {
      return;
    }
    const recordHex = readHex(pointer, length);
    if (!recordHex) {
      return;
    }
    send({
      type: 'record',
      api: api,
      direction: direction,
      sequence: ++recordSequence,
      size: length,
      record_hex: recordHex,
      captured_at: new Date().toISOString(),
    });
  } catch (error) {
    send({ type: 'hook_error', hook: api, error: String(error) });
  }
}

function hookWriteKeyLog(base) {
  Interceptor.attach(base.add(CONFIG.writeKeyLog), {
    onEnter() {
      try {
        const labelPointer = this.context.rbx;
        const labelLength = this.context.rcx.toInt32();
        const randomPointer = this.context.rdi;
        const randomLength = this.context.rsi.toInt32();
        const secretPointer = this.context.r9;
        const secretLength = this.context.r10.toInt32();
        if (labelLength <= 0 || labelLength > 128 || secretLength <= 0 || secretLength > 128) {
          return;
        }
        if (!labelPointer || labelPointer.isNull() || !secretPointer || secretPointer.isNull()) {
          return;
        }
        let label = null;
        try {
          label = labelPointer.readUtf8String(labelLength);
        } catch (error) {
          return;
        }
        send({
          type: 'key',
          api: 'GoTLS.writeKeyLog',
          sequence: ++keySequence,
          address: secretPointer.toString(),
          size: secretLength,
          label: label,
          direction: directionOfLabel(label),
          client_random_hex: readHex(randomPointer, randomLength),
          secret_hex: readHex(secretPointer, secretLength),
          thread_id: Process.getCurrentThreadId(),
          captured_at: new Date().toISOString(),
        });
      } catch (error) {
        send({ type: 'hook_error', hook: 'writeKeyLog', error: String(error) });
      }
    },
  });
}

function hookConnWrite(base) {
  Interceptor.attach(base.add(CONFIG.connWrite), {
    onEnter() {
      try {
        // meth: (*Conn).write(data []byte) => AX=Conn, BX=data.ptr, CX=data.len。
        captureRecord('client_to_server', 'GoConnWrite', this.context.rbx, this.context.rcx.toInt32());
      } catch (error) {
        send({ type: 'hook_error', hook: 'Conn.write', error: String(error) });
      }
    },
  });
}

function hookHalfConnDecrypt(base) {
  Interceptor.attach(base.add(CONFIG.halfConnDecrypt), {
    onEnter() {
      try {
        // meth: (*halfConn).decrypt(record []byte) => AX=halfConn, BX=record.ptr, CX=record.len。
        captureRecord('server_to_client', 'GoHalfConnDecrypt', this.context.rbx, this.context.rcx.toInt32());
      } catch (error) {
        send({ type: 'hook_error', hook: 'halfConn.decrypt', error: String(error) });
      }
    },
  });
}

const mainModule = findMainModule();
send({
  type: 'module',
  module: mainModule.name,
  module_base: mainModule.base.toString(),
});
hookWriteKeyLog(mainModule.base);
hookConnWrite(mainModule.base);
hookHalfConnDecrypt(mainModule.base);
