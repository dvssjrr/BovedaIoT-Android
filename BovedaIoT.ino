#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <Keypad.h>
#include <SoftwareSerial.h>
#include <EEPROM.h>

// Bluetooth HC-05 en pines libres (RX=10 -> TX HC-05, TX=A0 -> RX HC-05 con divisor 3.3V)
SoftwareSerial btSerial(10, A0);

// Pantalla LCD 16x2 I2C (direccion 0x27)
LiquidCrystal_I2C lcd(0x27, 16, 2);

// Teclado Matricial 4x4 (pines 2 al 9)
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

// Actuadores indicadores
const int pinLedVerde = 12;
const int pinLedRojo = 11;

// Parametros de seguridad e integridad (ISO 27000 / 27400)
const String CLAVE_SECRETA_IOT = "BOVEDA_ISO27400_KEY";
unsigned long ultimoSeqRecibido = 0;

// Almacenamiento temporal (Buffer circular en SRAM + EEPROM)
const int MAX_BUFFER = 10;
String bufferEventos[MAX_BUFFER];
int bufferCount = 0;
const int ADDR_INTENTOS_EEPROM = 0;

// Maquina de estados (Fail-Safe por defecto)
enum Estado { BLOQUEADO_FAILSAFE, PEDIENDO_CLAVE, ACCESO_CONCEDIDO };
Estado estadoActual = PEDIENDO_CLAVE;

String claveCorrecta = "12345";
String claveIngresada = "";
byte intentosFallidos = 0;
const byte MAX_INTENTOS = 3;

String tramaEntrante = "";
unsigned long ultimoLatidoApp = 0;
const unsigned long TIMEOUT_FAILSAFE_MS = 18000;
bool enlaceAppActivo = false;

String calcularChecksum(String datos) {
  unsigned long hash = 5381;
  String combinado = CLAVE_SECRETA_IOT + "|" + datos;
  for (unsigned int i = 0; i < combinado.length(); i++) {
    hash = ((hash << 5) + hash) + (byte)combinado[i];
  }
  char hexBuf[9];
  sprintf(hexBuf, "%08lX", hash);
  return String(hexBuf);
}

void guardarEventoTemporal(String evento) {
  if (bufferCount < MAX_BUFFER) {
    bufferEventos[bufferCount++] = evento;
  } else {
    for (int i = 1; i < MAX_BUFFER; i++) {
      bufferEventos[i - 1] = bufferEventos[i];
    }
    bufferEventos[MAX_BUFFER - 1] = evento;
  }
}

void enviarTramaSegura(String tipo, String payload) {
  String cuerpo = tipo + "|" + String(millis() / 1000) + "|" + payload;
  String firma = calcularChecksum(cuerpo);
  String paquete = "<" + cuerpo + "|" + firma + ">";
  btSerial.println(paquete);
  Serial.println("TX BT -> " + paquete);
}

void vaciarBufferSiHayEnlace() {
  if (!enlaceAppActivo || bufferCount == 0) return;
  for (int i = 0; i < bufferCount; i++) {
    enviarTramaSegura("SYNC_EVT", bufferEventos[i]);
    delay(60);
  }
  bufferCount = 0;
}

void aplicarFailSafe(String motivo) {
  estadoActual = BLOQUEADO_FAILSAFE;
  digitalWrite(pinLedVerde, LOW);
  digitalWrite(pinLedRojo, HIGH);
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print("FAIL-SAFE ACTIVO");
  lcd.setCursor(0, 1);
  lcd.print(motivo.substring(0, 16));
  guardarEventoTemporal("FAILSAFE:" + motivo);
}

void mostrarPantallaClave() {
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print("Boveda IoT Lista");
  lcd.setCursor(0, 1);
  lcd.print("Clave: ");
}

void procesarComandoApp(String paquete) {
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

  String cuerpoVerificacion = tipo + "|" + seqStr + "|" + accion;
  if (calcularChecksum(cuerpoVerificacion) != firmaRecibida) {
    enviarTramaSegura("ERR_401", "INTEGRIDAD_INVALIDA");
    aplicarFailSafe("FIRMA_INVALIDA");
    return;
  }

  unsigned long seq = seqStr.toInt();
  if (seq <= ultimoSeqRecibido && seq != 1) {
    enviarTramaSegura("ERR_401", "REPLAY_DETECTADO");
    return;
  }
  ultimoSeqRecibido = seq;
  enlaceAppActivo = true;
  ultimoLatidoApp = millis();

  if (accion == "VALIDAR_OK") {
    estadoActual = ACCESO_CONCEDIDO;
    intentosFallidos = 0;
    EEPROM.update(ADDR_INTENTOS_EEPROM, 0);
    digitalWrite(pinLedRojo, LOW);
    digitalWrite(pinLedVerde, HIGH);
    lcd.clear();
    lcd.setCursor(0, 0);
    lcd.print("ACCESO VALIDADO");
    lcd.setCursor(0, 1);
    lcd.print("Canal BT Seguro");
    enviarTramaSegura("ACK", "BOVEDA_ABIERTA");
    vaciarBufferSiHayEnlace();
  } else if (accion == "BLOQUEAR" || accion == "FAILSAFE") {
    aplicarFailSafe("CMD_REMOTO");
    enviarTramaSegura("ACK", "BOVEDA_BLOQUEADA");
  } else if (accion == "RESET_LOCAL") {
    estadoActual = PEDIENDO_CLAVE;
    intentosFallidos = 0;
    EEPROM.update(ADDR_INTENTOS_EEPROM, 0);
    digitalWrite(pinLedVerde, LOW);
    digitalWrite(pinLedRojo, HIGH);
    mostrarPantallaClave();
    enviarTramaSegura("ACK", "SISTEMA_RESTAURADO");
  } else if (accion == "CONSULTAR_ESTADO") {
    String est = (estadoActual == ACCESO_CONCEDIDO) ? "ABIERTA" : "BLOQUEADA";
    enviarTramaSegura("ESTADO", est + "_BUF:" + String(bufferCount));
    vaciarBufferSiHayEnlace();
  } else if (accion == "PING") {
    enviarTramaSegura("PONG", "OK");
    vaciarBufferSiHayEnlace();
  }
}

void setup() {
  Serial.begin(9600);
  btSerial.begin(38400);

  lcd.init();
  lcd.backlight();

  pinMode(pinLedVerde, OUTPUT);
  pinMode(pinLedRojo, OUTPUT);

  // Bloqueo seguro por defecto al energizar
  digitalWrite(pinLedRojo, HIGH);
  digitalWrite(pinLedVerde, LOW);

  intentosFallidos = EEPROM.read(ADDR_INTENTOS_EEPROM);
  if (intentosFallidos >= MAX_INTENTOS) {
    aplicarFailSafe("BLOQUEO_EEPROM");
  } else {
    mostrarPantallaClave();
  }
}

void loop() {
  // 1. Recepcion serial no bloqueante desde Android
  while (btSerial.available() > 0) {
    char c = (char)btSerial.read();
    if (c == '\n' || c == '\r') {
      if (tramaEntrante.length() > 0) {
        tramaEntrante.trim();
        procesarComandoApp(tramaEntrante);
        tramaEntrante = "";
      }
    } else {
      tramaEntrante += c;
    }
  }

  // 2. Plan de contingencia por perdida de enlace con la app
  if (enlaceAppActivo && (millis() - ultimoLatidoApp > TIMEOUT_FAILSAFE_MS)) {
    enlaceAppActivo = false;
    aplicarFailSafe("PERDIDA_ENLACE");
  }

  // 3. Lectura local del Keypad 4x4
  char tecla = keypad.getKey();
  if (tecla) {
    if (tecla == 'D') {
      aplicarFailSafe("BLOQUEO_MANUAL");
      if (enlaceAppActivo) enviarTramaSegura("EVT", "BLOQUEO_MANUAL_KEYPAD");
      return;
    }

    if (estadoActual == PEDIENDO_CLAVE) {
      if (tecla == '#') {
        if (claveIngresada == claveCorrecta) {
          estadoActual = ACCESO_CONCEDIDO;
          intentosFallidos = 0;
          EEPROM.update(ADDR_INTENTOS_EEPROM, 0);
          digitalWrite(pinLedRojo, LOW);
          digitalWrite(pinLedVerde, HIGH);
          lcd.clear();
          lcd.setCursor(0, 0);
          lcd.print("Clave Correcta");
          lcd.setCursor(0, 1);
          lcd.print("Boveda Activa");
          String evt = "KEYPAD_OK";
          if (enlaceAppActivo) enviarTramaSegura("EVT", evt);
          else guardarEventoTemporal(evt);
        } else {
          intentosFallidos++;
          EEPROM.update(ADDR_INTENTOS_EEPROM, intentosFallidos);
          String evt = "KEYPAD_FAIL_" + String(intentosFallidos);
          if (enlaceAppActivo) enviarTramaSegura("ERR_401", evt);
          else guardarEventoTemporal(evt);

          if (intentosFallidos >= MAX_INTENTOS) {
            aplicarFailSafe("MAX_INTENTOS");
          } else {
            lcd.clear();
            lcd.setCursor(0, 0);
            lcd.print("Clave Incorrecta");
            lcd.setCursor(0, 1);
            lcd.print("Intento " + String(intentosFallidos));
          }
        }
        claveIngresada = "";
      } else if (tecla == '*') {
        claveIngresada = "";
        mostrarPantallaClave();
      } else if (claveIngresada.length() < 5) {
        claveIngresada += tecla;
        lcd.setCursor(7, 1);
        for (unsigned int i = 0; i < claveIngresada.length(); i++) lcd.print("*");
      }
    } else if (estadoActual == ACCESO_CONCEDIDO && tecla == '*') {
      estadoActual = PEDIENDO_CLAVE;
      digitalWrite(pinLedVerde, LOW);
      digitalWrite(pinLedRojo, HIGH);
      mostrarPantallaClave();
      if (enlaceAppActivo) enviarTramaSegura("EVT", "CIERRE_LOCAL");
    }
  }
}