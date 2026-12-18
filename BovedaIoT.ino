/*
 * Bóveda IoT — Firmware Arduino UNO (versión Evaluación 4)
 * Asignatura: Aplicaciones Móviles para IoT (TI3042) — INACAP Temuco
 * Integrantes: Damián Bravo, Antonio Guzmán, Eduardo Jara
 *
 * Cambios respecto a la versión de la Evaluación 3 (retroalimentación docente):
 *  - Se eliminan los secretos del código fuente: la clave HMAC del dispositivo y el PIN
 *    del teclado se cargan una sola vez por USB (modo aprovisionamiento) y quedan en EEPROM.
 *  - El checksum DJB2 se reemplaza por HMAC-SHA256 (librería "Crypto" de Rhys Weatherley),
 *    truncado a 16 bytes (32 caracteres hexadecimales).
 *  - Anti-replay real: el SEQ de los comandos que cambian el estado se guarda en EEPROM,
 *    y ya no existe la excepción "seq == 1". Las tramas salientes llevan un contador
 *    monótono (contador de arranques en EEPROM + contador en RAM).
 *  - El enlace HC-05 vuelve a 9600 baudios (valor por defecto del módulo en modo datos).
 *  - Se limita la trama entrante a 160 caracteres.
 *  - Tecla 'C': enciende/apaga la luz de fondo del LCD (para las pruebas energéticas).
 *
 * Librerías (Gestor de librerías del Arduino IDE):
 *  - LiquidCrystal I2C (Frank de Brabander)   - Keypad (Mark Stanley, Alexander Brevig)
 *  - Crypto (Rhys Weatherley)
 *
 * Primer uso (aprovisionamiento por el Monitor Serie, 9600 baudios, fin de línea "Nueva línea"):
 *    KEY:<32 caracteres hexadecimales>   (la misma clave que muestra la app al configurarla)
 *    PIN:<4 a 8 dígitos>
 *    FIN
 *  Para borrar todo y volver a aprovisionar: escribir  BORRAR_TODO  en el Monitor Serie.
 */

#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <Keypad.h>
#include <SoftwareSerial.h>
#include <EEPROM.h>
#include <Crypto.h>
#include <SHA256.h>

// ---------- Hardware ----------
SoftwareSerial btSerial(10, A0);          // RX=D10 <- TX HC-05 | TX=A0 -> RX HC-05 (divisor 1k/2k)
LiquidCrystal_I2C lcd(0x27, 16, 2);

const byte ROWS = 4;
const byte COLS = 4;
char keys[ROWS][COLS] = {
  {'1', '2', '3', 'A'},
  {'4', '5', '6', 'B'},
  {'7', '8', '9', 'C'},
  {'*', '0', '#', 'D'}
};
byte rowPins[ROWS] = {2, 3, 4, 5};
byte colPins[COLS] = {6, 7, 8, 9};
Keypad keypad = Keypad(makeKeymap(keys), rowPins, colPins, ROWS, COLS);

const int pinLedVerde = 12;
const int pinLedRojo = 11;

// ---------- Mapa de EEPROM ----------
const int ADDR_INTENTOS   = 0;   // 1 byte
const int ADDR_MAGIC      = 1;   // 1 byte (0xB7 = aprovisionado)
const int ADDR_CLAVE      = 2;   // 16 bytes: clave HMAC del dispositivo
const int ADDR_PIN_LEN    = 18;  // 1 byte
const int ADDR_PIN_HMAC   = 19;  // 16 bytes: HMAC(clave, "PIN|" + pin)
const int ADDR_ULT_SEQ    = 35;  // 4 bytes: último SEQ de comando que cambió el estado
const int ADDR_ARRANQUES  = 39;  // 2 bytes: contador de arranques
const byte MAGIC_OK       = 0xB7;

const byte LARGO_CLAVE = 16;
const byte LARGO_FIRMA = 16;      // bytes del HMAC que viajan en la trama (32 hex)
const unsigned int MAX_TRAMA = 160;

byte claveDispositivo[LARGO_CLAVE];
byte pinHmac[LARGO_FIRMA];
byte pinLen = 0;

// ---------- Estado ----------
enum Estado { BLOQUEADO_FAILSAFE, PEDIENDO_CLAVE, ACCESO_CONCEDIDO, SIN_APROVISIONAR };
Estado estadoActual = PEDIENDO_CLAVE;

String claveIngresada = "";
byte intentosFallidos = 0;
const byte MAX_INTENTOS = 3;

uint32_t ultimoSeqRecibido = 0;          // en RAM (se inicializa desde EEPROM)
uint16_t arranques = 0;
uint16_t contadorTx = 0;

String tramaEntrante = "";
bool tramaDesbordada = false;
String lineaUsb = "";

unsigned long ultimoLatidoApp = 0;
const unsigned long TIMEOUT_FAILSAFE_MS = 18000;
bool enlaceAppActivo = false;
bool luzLcd = true;

// Almacenamiento temporal de eventos (en RAM)
const int MAX_BUFFER = 8;
String bufferEventos[MAX_BUFFER];
int bufferCount = 0;

SHA256 sha256;

// ---------- Utilidades criptográficas ----------
void hmacTruncado(const char* datos, unsigned int largo, byte* salida) {
  byte completo[32];
  sha256.resetHMAC(claveDispositivo, LARGO_CLAVE);
  sha256.update((const byte*)datos, largo);
  sha256.finalizeHMAC(claveDispositivo, LARGO_CLAVE, completo, sizeof(completo));
  memcpy(salida, completo, LARGO_FIRMA);
}

String aHex(const byte* datos, byte largo) {
  const char* hex = "0123456789ABCDEF";
  String s;
  s.reserve(largo * 2);
  for (byte i = 0; i < largo; i++) {
    s += hex[datos[i] >> 4];
    s += hex[datos[i] & 0x0F];
  }
  return s;
}

int valorHex(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

String firmar(const String& cuerpo) {
  byte firma[LARGO_FIRMA];
  hmacTruncado(cuerpo.c_str(), cuerpo.length(), firma);
  return aHex(firma, LARGO_FIRMA);
}

// Comparación en tiempo constante (evita filtrar información por tiempo de respuesta)
bool iguales(const String& a, const String& b) {
  if (a.length() != b.length()) return false;
  byte dif = 0;
  for (unsigned int i = 0; i < a.length(); i++) dif |= (byte)(toupper(a[i]) ^ toupper(b[i]));
  return dif == 0;
}

// ---------- Tramas ----------
void enviarTramaSegura(const String& tipo, const String& payload) {
  contadorTx++;
  uint32_t seqTx = ((uint32_t)arranques << 16) | contadorTx;
  String cuerpo = tipo + "|" + String(seqTx) + "|" + payload;
  String paquete = "<" + cuerpo + "|" + firmar(cuerpo) + ">";
  btSerial.println(paquete);
  Serial.print(F("TX BT -> "));
  Serial.println(paquete);
}

void guardarEventoTemporal(const String& evento) {
  if (bufferCount < MAX_BUFFER) {
    bufferEventos[bufferCount++] = evento;
  } else {
    for (int i = 1; i < MAX_BUFFER; i++) bufferEventos[i - 1] = bufferEventos[i];
    bufferEventos[MAX_BUFFER - 1] = evento;
  }
}

void notificar(const String& tipo, const String& evento) {
  if (enlaceAppActivo) enviarTramaSegura(tipo, evento);
  else guardarEventoTemporal(evento);
}

void vaciarBufferSiHayEnlace() {
  if (!enlaceAppActivo || bufferCount == 0) return;
  for (int i = 0; i < bufferCount; i++) {
    enviarTramaSegura("SYNC_EVT", bufferEventos[i]);
    delay(60);
  }
  bufferCount = 0;
}

// ---------- Pantallas y estados ----------
void aplicarFailSafe(const String& motivo) {
  estadoActual = BLOQUEADO_FAILSAFE;
  digitalWrite(pinLedVerde, LOW);
  digitalWrite(pinLedRojo, HIGH);
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print(F("FAIL-SAFE ACTIVO"));
  lcd.setCursor(0, 1);
  lcd.print(motivo.substring(0, 16));
  guardarEventoTemporal("FAILSAFE:" + motivo);
}

void mostrarPantallaClave() {
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print(F("Boveda IoT Lista"));
  lcd.setCursor(0, 1);
  lcd.print(F("Clave: "));
}

void pantallaSinAprovisionar() {
  estadoActual = SIN_APROVISIONAR;
  digitalWrite(pinLedVerde, LOW);
  digitalWrite(pinLedRojo, HIGH);
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print(F("SIN CONFIGURAR"));
  lcd.setCursor(0, 1);
  lcd.print(F("Usar USB Serial"));
}

void reiniciarIntentos() {
  intentosFallidos = 0;
  EEPROM.update(ADDR_INTENTOS, 0);
}

bool pinCorrecto(const String& pin) {
  if (pin.length() != pinLen) return false;
  String datos = "PIN|" + pin;
  byte calculado[LARGO_FIRMA];
  hmacTruncado(datos.c_str(), datos.length(), calculado);
  byte dif = 0;
  for (byte i = 0; i < LARGO_FIRMA; i++) dif |= calculado[i] ^ pinHmac[i];
  return dif == 0;
}

// ---------- Aprovisionamiento por USB (los secretos no viven en el código) ----------
bool claveCargada = false;

void procesarLineaUsb(String linea) {
  linea.trim();
  if (linea == "BORRAR_TODO") {
    for (int i = 0; i < ADDR_ARRANQUES; i++) EEPROM.update(i, 0xFF);
    EEPROM.update(ADDR_INTENTOS, 0);
    claveCargada = false;
    pinLen = 0;
    ultimoSeqRecibido = 0;
    Serial.println(F("EEPROM borrada. Envie KEY:, PIN: y FIN para reconfigurar."));
    pantallaSinAprovisionar();
    return;
  }
  if (estadoActual != SIN_APROVISIONAR) {
    Serial.println(F("Dispositivo ya aprovisionado. Use BORRAR_TODO para reconfigurar."));
    return;
  }
  if (linea.startsWith("KEY:")) {
    String hex = linea.substring(4);
    if (hex.length() != LARGO_CLAVE * 2) {
      Serial.println(F("ERROR: la clave debe tener 32 caracteres hex."));
      return;
    }
    for (byte i = 0; i < LARGO_CLAVE; i++) {
      int a = valorHex(hex[2 * i]), b = valorHex(hex[2 * i + 1]);
      if (a < 0 || b < 0) {
        Serial.println(F("ERROR: caracter no hexadecimal."));
        return;
      }
      claveDispositivo[i] = (byte)((a << 4) | b);
    }
    claveCargada = true;
    Serial.println(F("Clave recibida. Ahora envie PIN:<4 a 8 digitos>"));
  } else if (linea.startsWith("PIN:")) {
    if (!claveCargada) {
      Serial.println(F("ERROR: primero envie KEY:"));
      return;
    }
    String pin = linea.substring(4);
    bool soloDigitos = pin.length() >= 4 && pin.length() <= 8;
    for (unsigned int i = 0; i < pin.length() && soloDigitos; i++) soloDigitos = isDigit(pin[i]);
    if (!soloDigitos) {
      Serial.println(F("ERROR: el PIN debe tener 4 a 8 digitos."));
      return;
    }
    pinLen = pin.length();
    String datos = "PIN|" + pin;
    hmacTruncado(datos.c_str(), datos.length(), pinHmac);
    Serial.println(F("PIN recibido. Envie FIN para guardar."));
  } else if (linea == "FIN") {
    if (!claveCargada || pinLen == 0) {
      Serial.println(F("ERROR: faltan KEY o PIN."));
      return;
    }
    for (byte i = 0; i < LARGO_CLAVE; i++) EEPROM.update(ADDR_CLAVE + i, claveDispositivo[i]);
    EEPROM.update(ADDR_PIN_LEN, pinLen);
    for (byte i = 0; i < LARGO_FIRMA; i++) EEPROM.update(ADDR_PIN_HMAC + i, pinHmac[i]);
    EEPROM.put(ADDR_ULT_SEQ, (uint32_t)0);
    EEPROM.update(ADDR_MAGIC, MAGIC_OK);
    reiniciarIntentos();
    ultimoSeqRecibido = 0;
    Serial.println(F("Aprovisionamiento completo. Cierre el Monitor Serie."));
    estadoActual = PEDIENDO_CLAVE;
    digitalWrite(pinLedRojo, HIGH);
    mostrarPantallaClave();
  }
}

// ---------- Comandos desde la app ----------
bool esComandoQueCambiaEstado(const String& accion) {
  return accion == "VALIDAR_OK" || accion == "BLOQUEAR" || accion == "FAILSAFE" || accion == "RESET_LOCAL";
}

void procesarComandoApp(const String& paquete) {
  if (estadoActual == SIN_APROVISIONAR) return;
  if (!paquete.startsWith("<") || !paquete.endsWith(">")) return;
  String contenido = paquete.substring(1, paquete.length() - 1);

  int p1 = contenido.indexOf('|');
  int p2 = contenido.indexOf('|', p1 + 1);
  int p3 = contenido.lastIndexOf('|');
  if (p1 == -1 || p2 == -1 || p3 == -1 || p2 == p3) {
    enviarTramaSegura("ERR", "TRAMA_MALFORMADA");
    return;
  }

  String tipo = contenido.substring(0, p1);
  String seqStr = contenido.substring(p1 + 1, p2);
  String accion = contenido.substring(p2 + 1, p3);
  String firmaRecibida = contenido.substring(p3 + 1);

  if (!iguales(firmar(tipo + "|" + seqStr + "|" + accion), firmaRecibida)) {
    enviarTramaSegura("ERR_401", "HMAC_INVALIDO");
    aplicarFailSafe("FIRMA_INVALIDA");
    return;
  }

  uint32_t seq = strtoul(seqStr.c_str(), nullptr, 10);
  if (seq <= ultimoSeqRecibido) {
    enviarTramaSegura("ERR_401", "REPLAY_DETECTADO");
    return;
  }
  ultimoSeqRecibido = seq;
  if (esComandoQueCambiaEstado(accion)) {
    EEPROM.put(ADDR_ULT_SEQ, seq);   // solo comandos críticos: cuida la vida útil de la EEPROM
  }
  enlaceAppActivo = true;
  ultimoLatidoApp = millis();

  if (accion == "VALIDAR_OK") {
    if (estadoActual == BLOQUEADO_FAILSAFE) {
      enviarTramaSegura("ERR_401", "REQUIERE_RESET_LOCAL");
      return;
    }
    estadoActual = ACCESO_CONCEDIDO;
    reiniciarIntentos();
    digitalWrite(pinLedRojo, LOW);
    digitalWrite(pinLedVerde, HIGH);
    lcd.clear();
    lcd.setCursor(0, 0);
    lcd.print(F("ACCESO VALIDADO"));
    lcd.setCursor(0, 1);
    lcd.print(F("Canal BT + HMAC"));
    enviarTramaSegura("ACK", "BOVEDA_ABIERTA");
    vaciarBufferSiHayEnlace();
  } else if (accion == "BLOQUEAR" || accion == "FAILSAFE") {
    aplicarFailSafe("CMD_REMOTO");
    enviarTramaSegura("ACK", "BOVEDA_BLOQUEADA");
  } else if (accion == "RESET_LOCAL") {
    estadoActual = PEDIENDO_CLAVE;
    reiniciarIntentos();
    claveIngresada = "";
    digitalWrite(pinLedVerde, LOW);
    digitalWrite(pinLedRojo, HIGH);
    mostrarPantallaClave();
    enviarTramaSegura("ACK", "SISTEMA_RESTAURADO");
  } else if (accion == "CONSULTAR_ESTADO") {
    String est = (estadoActual == ACCESO_CONCEDIDO) ? "ABIERTA" : (estadoActual == BLOQUEADO_FAILSAFE ? "FAILSAFE" : "BLOQUEADA");
    enviarTramaSegura("ESTADO", est + "_BUF:" + String(bufferCount));
    vaciarBufferSiHayEnlace();
  } else if (accion == "PING") {
    enviarTramaSegura("PONG", "OK");
    vaciarBufferSiHayEnlace();
  } else {
    enviarTramaSegura("ERR", "ACCION_DESCONOCIDA");
  }
}

// ---------- setup / loop ----------
void setup() {
  Serial.begin(9600);
  btSerial.begin(9600);            // HC-05 en modo datos: 9600 8N1 por defecto

  lcd.init();
  lcd.backlight();

  pinMode(pinLedVerde, OUTPUT);
  pinMode(pinLedRojo, OUTPUT);
  digitalWrite(pinLedRojo, HIGH);  // bloqueo seguro por defecto al energizar
  digitalWrite(pinLedVerde, LOW);

  tramaEntrante.reserve(MAX_TRAMA + 1);

  // Contador de arranques: hace que el SEQ de las tramas salientes nunca se repita
  EEPROM.get(ADDR_ARRANQUES, arranques);
  if (arranques == 0xFFFF) arranques = 0;
  arranques++;
  EEPROM.put(ADDR_ARRANQUES, arranques);

  if (EEPROM.read(ADDR_MAGIC) != MAGIC_OK) {
    Serial.println(F("Boveda IoT SIN APROVISIONAR. Envie KEY:<32 hex>, PIN:<digitos>, FIN"));
    pantallaSinAprovisionar();
    return;
  }

  for (byte i = 0; i < LARGO_CLAVE; i++) claveDispositivo[i] = EEPROM.read(ADDR_CLAVE + i);
  pinLen = EEPROM.read(ADDR_PIN_LEN);
  for (byte i = 0; i < LARGO_FIRMA; i++) pinHmac[i] = EEPROM.read(ADDR_PIN_HMAC + i);
  EEPROM.get(ADDR_ULT_SEQ, ultimoSeqRecibido);
  if (ultimoSeqRecibido == 0xFFFFFFFFUL) ultimoSeqRecibido = 0;

  intentosFallidos = EEPROM.read(ADDR_INTENTOS);
  if (intentosFallidos == 0xFF) intentosFallidos = 0;
  if (intentosFallidos >= MAX_INTENTOS) {
    aplicarFailSafe("BLOQUEO_EEPROM");
  } else {
    mostrarPantallaClave();
  }
  Serial.println(F("Boveda IoT iniciada."));
}

void loop() {
  // 0. Aprovisionamiento / mantenimiento por USB
  while (Serial.available() > 0) {
    char c = (char)Serial.read();
    if (c == '\n' || c == '\r') {
      if (lineaUsb.length() > 0) {
        procesarLineaUsb(lineaUsb);
        lineaUsb = "";
      }
    } else if (lineaUsb.length() < 48) {
      lineaUsb += c;
    }
  }
  if (estadoActual == SIN_APROVISIONAR) return;

  // 1. Recepción serial no bloqueante desde Android (máximo 160 caracteres por trama)
  while (btSerial.available() > 0) {
    char c = (char)btSerial.read();
    if (c == '\n' || c == '\r') {
      if (tramaEntrante.length() > 0 && !tramaDesbordada) {
        tramaEntrante.trim();
        procesarComandoApp(tramaEntrante);
      } else if (tramaDesbordada) {
        enviarTramaSegura("ERR", "TRAMA_DEMASIADO_LARGA");
      }
      tramaEntrante = "";
      tramaDesbordada = false;
    } else if (tramaEntrante.length() < MAX_TRAMA) {
      tramaEntrante += c;
    } else {
      tramaDesbordada = true;
    }
  }

  // 2. Plan de contingencia por pérdida de enlace con la app
  if (enlaceAppActivo && (millis() - ultimoLatidoApp > TIMEOUT_FAILSAFE_MS)) {
    enlaceAppActivo = false;
    aplicarFailSafe("PERDIDA_ENLACE");
  }

  // 3. Lectura local del teclado 4x4
  char tecla = keypad.getKey();
  if (!tecla) return;

  if (tecla == 'C') {                      // luz de fondo LCD (pruebas energéticas)
    luzLcd = !luzLcd;
    if (luzLcd) lcd.backlight(); else lcd.noBacklight();
    return;
  }
  if (tecla == 'D') {
    aplicarFailSafe("BLOQUEO_MANUAL");
    if (enlaceAppActivo) enviarTramaSegura("EVT", "BLOQUEO_MANUAL_KEYPAD");
    return;
  }

  if (estadoActual == PEDIENDO_CLAVE) {
    if (tecla == '#') {
      if (pinCorrecto(claveIngresada)) {
        estadoActual = ACCESO_CONCEDIDO;
        reiniciarIntentos();
        digitalWrite(pinLedRojo, LOW);
        digitalWrite(pinLedVerde, HIGH);
        lcd.clear();
        lcd.setCursor(0, 0);
        lcd.print(F("Clave Correcta"));
        lcd.setCursor(0, 1);
        lcd.print(F("Boveda Activa"));
        notificar("EVT", "KEYPAD_OK");
      } else {
        intentosFallidos++;
        EEPROM.update(ADDR_INTENTOS, intentosFallidos);
        notificar("ERR_401", "KEYPAD_FAIL_" + String(intentosFallidos));
        if (intentosFallidos >= MAX_INTENTOS) {
          aplicarFailSafe("MAX_INTENTOS");
          if (enlaceAppActivo) enviarTramaSegura("EVT", "BLOQUEO_EEPROM:MAX_INTENTOS_KEYPAD");
        } else {
          lcd.clear();
          lcd.setCursor(0, 0);
          lcd.print(F("Clave Incorrecta"));
          lcd.setCursor(0, 1);
          lcd.print("Intento " + String(intentosFallidos));
        }
      }
      claveIngresada = "";
    } else if (tecla == '*') {
      claveIngresada = "";
      mostrarPantallaClave();
    } else if (isDigit(tecla) && claveIngresada.length() < 8) {
      claveIngresada += tecla;
      lcd.setCursor(7, 1);
      for (unsigned int i = 0; i < claveIngresada.length(); i++) lcd.print('*');
    }
  } else if (estadoActual == ACCESO_CONCEDIDO && tecla == '*') {
    estadoActual = PEDIENDO_CLAVE;
    digitalWrite(pinLedVerde, LOW);
    digitalWrite(pinLedRojo, HIGH);
    mostrarPantallaClave();
    if (enlaceAppActivo) enviarTramaSegura("EVT", "CIERRE_LOCAL");
  }
}
