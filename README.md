# Bóveda IoT — Aplicación Móvil Android (Evaluación 4)

**Asignatura:** Aplicaciones Móviles para IoT (TI3042)  
**Institución:** INACAP Temuco  
**Integrantes:** Damián Bravo, Eduardo Jara, Antonio Guzmán  

---

## 📌 Descripción del Proyecto

Este proyecto corresponde a la **Evaluación 4** de la asignatura Aplicaciones Móviles para IoT. Consiste en una aplicación Android nativa desarrollada en **Kotlin** con **Jetpack Compose (Material 3)**, diseñada para el control y gestión segura de un sistema de **Bóveda IoT** conectado a un microcontrolador **Arduino UNO** mediante comunicación Bluetooth **HC-05** (a 9600 baudios).

La arquitectura cumple con el estándar de ciberseguridad **ISO 27400** e integra almacenamiento cifrado mediante **Android Keystore / AES-256**.

---

## 🛡️ Mejoras de Seguridad de la Evaluación 4

1. **Firmas Criptográficas HMAC-SHA256**: Se reemplazó el checksum DJB2 por **HMAC-SHA256** truncado a 16 bytes (32 caracteres hexadecimales en mayúscula).
2. **Protección Anti-Replay con SEQ Monótono**: Toda trama enviada y recibida lleva un contador de secuencia (`SEQ`) estrictamente creciente y guardado en EEPROM en el Arduino, eliminando excepciones de reinicio.
3. **Aprovisionamiento de Secretos por USB**: La clave HMAC (`KEY`) y el `PIN` del teclado no están cableados en el código fuente del Arduino; se aprovisionan una sola vez vía USB Serial y residen en EEPROM.
4. **Almacenamiento Cifrado (HU-02)**: Utilización de `EncryptedSharedPreferences` (AES-256 SIV/GCM con Android Keystore) para la gestión de credenciales y claves locales.
5. **Contingencia Fail-Safe por Defecto**: El sistema inicia en estado de bloqueo ante cualquier fallo de enlace serial, desconexión o manipulación indebida.

---

## 🚀 Instrucciones de Instalación y Ejecución

### 1. Clonar el Repositorio
```bash
git clone https://github.com/dvssjrr/BovedaIoT-Android.git
```

### 2. Abrir y Compilar en Android Studio
1. Abrir la carpeta del proyecto en **Android Studio**.
2. Dejar que Gradle sincronice las dependencias (`compileSdk 37`, `minSdk 24`).
3. Compilar e instalar la app en un dispositivo Android o emulador.

### 3. Aprovisionar el Arduino UNO (Firmware `BovedaIoT.ino`)
1. Abrir `BovedaIoT.ino` en el Arduino IDE.
2. Instalar las librerías necesarias:
   - `LiquidCrystal I2C` (Frank de Brabander)
   - `Keypad` (Mark Stanley, Alexander Brevig)
   - `Crypto` (Rhys Weatherley)
3. Cargar el programa al Arduino UNO.
4. Abrir el **Monitor Serie** del Arduino IDE a **9600 baudios** con ajuste `"Nueva línea"` (`\n`).
5. Enviar las siguientes líneas para aprovisionar los secretos en EEPROM:
   ```text
   KEY:413034325F455641345F4B4559303031
   PIN:1234
   FIN
   ```
   *(Nota: si deseas reconfigurar o borrar la EEPROM, escribe `BORRAR_TODO` en el Monitor Serie).*

### 4. Usar la Aplicación Android
1. Iniciar sesión en la app con la clave maestra por defecto: `Boveda2026!`
2. En la pantalla principal, presionar **"Conectar BT"** y seleccionar el módulo **HC-05** emparejado.
3. Utilizar los botones de control para ejecutar acciones firmadas con HMAC-SHA256:
   - 🔓 **Validar Acceso** (`VALIDAR_OK`): Abre la bóveda.
   - 🔒 **Bloquear Remoto** (`BLOQUEAR`): Activa Fail-Safe.
   - 🔄 **Reset Keypad** (`RESET_LOCAL`): Restablece el teclado local.
   - 📋 **Estado** (`CONSULTAR_ESTADO`): Consulta el estado actual del microcontrolador.
   - 💓 **Ping** (`PING`): Prueba de latido supervisor (cada 8 segundos).

---

## 📁 Estructura del Código

```text
├── BovedaIoT.ino              # Firmware oficial Arduino UNO (Evaluación 4)
├── app/src/main/java/com/example/bodega/
│   ├── MainActivity.kt          # UI Jetpack Compose (Material 3) y Dashboard
│   ├── ArduinoBluetoothManager.kt # Gestión Bluetooth SPP 9600, tramas y supervisor
│   ├── VaultSecurity.kt         # Criptografía HMAC-SHA256, SEQ y Keystore AES-256
│   └── ui/theme/                # Estilos y tema de la aplicación
└── README.md                  # Documentación del proyecto
```
