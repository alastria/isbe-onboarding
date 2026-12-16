# Changelog

Todos los cambios relevantes de este proyecto se documentan en este fichero.

El formato se basa en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/)
y el proyecto sigue [Versionado Semántico](https://semver.org/lang/es/).

## [Unreleased]

Corrección de seguridad (ISBECORE-664): autorización mediante certificados.

### Cambios incompatibles

- **Administradores de CertSec por huella (ISBECORE-664).** Las páginas de administración de
  CertSec (`/admin`) solo admiten los certificados de cliente cuya huella SHA-256 figure en
  `CERTSEC_ADMIN_CERT_SHA256` (separadas por comas). Los atributos del certificado y su emisor ya no
  dan acceso, ni tampoco una aprobación en `approved_certificates`. Sin la variable nadie puede
  administrar, y una huella mal escrita impide arrancar.
- **Sin excepciones a la validación de certificados (ISBECORE-664).** Ningún identificador de
  organización queda exento de la validación eIDAS en `isbe-pro`, del flujo de organización ya
  registrada ni de la unicidad de su registro. Un certificado de pruebas debe aprobarse en
  `approved_certificates`.

### Seguridad

- Los certificados y claves de prueba local que genera `create-test-cert.sh` dejan de versionarse:
  `certs/` se ignora en Git. El script ya no sobrescribe claves existentes y las crea legibles solo
  por el usuario.
- Cada acceso a la administración de CertSec, permitido o denegado, queda registrado en el log con la
  huella del certificado.

### Requisitos de despliegue

1. Antes de desplegar, definir en cada entorno `CERTSEC_ADMIN_CERT_SHA256` con las huellas de los
   administradores (ver «CertSec administration» en el README). Para revocar a un administrador,
   quitar su huella y reiniciar.
2. Si en producción se usaba un certificado de pruebas sin validación eIDAS, aprobar en su lugar un
   certificado de pruebas en `approved_certificates` (ver «Manually approved certificates» en el
   README) y retirarlo al terminar.
3. Si el entorno viene de una versión anterior a la 1.1.0, aplicar también los requisitos de
   despliegue de la 1.1.0.

## [1.1.0]

Versión asociada a ISBEMAIN-32 («Onboarding de organizaciones v1.1.0»). Incluye las correcciones
de TMF (ISBECORE-463), el endurecimiento de la integración TSA (ISBECORE-478) y la aprobación
manual de certificados (CS-407, ahora ISBECORE-636).

### Cambios incompatibles

- **Configuración TSA obligatoria (ISBECORE-478).** Ya no hay URL ni credenciales de la TSA en el
  código. `TSA_URL` es obligatoria en `isbe-dev`, `isbe-pre` e `isbe-pro` y debe ser HTTPS;
  `TSA_USER` y `TSA_PASSWORD` (o `TSA_USER_FILE` / `TSA_PASSWORD_FILE`) son obligatorias en todos
  los perfiles. Si falta alguna o no es válida, el servidor no arranca y el error indica la variable.
- **`TSA_CA_CERT_URL` exige un pin.** Si se mantiene, hay que definir también
  `TSA_TRUST_ANCHOR_SHA256`; si no, el servidor no arranca. Sin ella se usan la raíz y la
  intermedia de DigitelTS incluidas en el repositorio.
- **El sellado de tiempo falla de forma cerrada.** Si la TSA no responde, rechaza las credenciales o
  el sello no supera la verificación, el registro no se completa y no se guarda nada (ni fila ni
  contrato). No existe ninguna variable para desactivar la verificación.
- **Cabecera del certificado de cliente (CS-407 / ISBECORE-636).** El certificado se lee solo de
  `tls-client-certificate`. Ya no se lee `X-Amzn-Mtls-Clientcert`: un despliegue cuyo proxy solo
  envíe esa cabecera deja de autenticar certificados (también en administración) hasta que el
  proxy envíe el certificado en `tls-client-certificate`.
- **Significado de `approved_certificates` (CS-407 / ISBECORE-636).** Antes, una fila solo asignaba
  un identificador de organización y el certificado seguía validándose con EU DSS. Ahora cada fila
  es una aprobación manual que se acepta **sin** consultar EU DSS. Las filas existentes deben
  revisarse antes de desplegar (ver «Requisitos de despliegue»).

### Añadido

- Aprobación manual de certificados (CS-407 / ISBECORE-636): los certificados de
  `approved_certificates` se aceptan para la organización aprobada como alternativa a la validación
  eIDAS, sin consultar EU DSS, en todos los perfiles. Se comprueban su vigencia, la fortaleza de la
  clave y su uso, y que no sean de CA. Nunca se marcan como eIDAS y la interfaz los distingue de los
  certificados validados por eIDAS. La aprobación nunca concede permisos de administración.
- CertSec consulta la lista de aprobados antes de rechazar un certificado sin
  `organizationIdentifier` ni `serialNumber`.
- `approved_certificates` admite `serial_number`, `given_name` y `surname` opcionales, verificados por
  ISBE en la aprobación. Solo completan los atributos que le faltan al certificado, tal como se
  introducen, y permiten emitir `user_identifier` y el nombre del representante en los tokens. Un
  valor distinto del que trae el certificado rechaza la aprobación, y cambiarlos invalida los procesos
  y sesiones SSO que usaban los anteriores.
- El formulario del contrato pide el nombre del representante cuando el certificado no lo incluye.
- Verificación completa de los sellos RFC 3161 (ISBECORE-478): firma CMS, cadena hasta las anclas de
  confianza, EKU de sellado de tiempo, vínculo ESS con el certificado firmante, huella, nonce,
  política y frescura. Revocación por CRL opcional (`TSA_REVOCATION_CHECK=crl`).
- Raíz e intermedia de DigitelTS versionadas en el repositorio (`tsaservice/trust/`).
- Nuevas variables TSA opcionales: `TSA_TRUST_ANCHORS_FILE`, `TSA_TRUST_ANCHOR_SHA256`,
  `TSA_INTERMEDIATES_FILE`, `TSA_HASH_ALGORITHM`, `TSA_POLICY_OID`, `TSA_NONCE`, `TSA_TIMEOUT` y
  `TSA_REVOCATION_CHECK` (ver `tsaservice/README.md`).
- Herramienta de diagnóstico `tsatool`, incluida en la imagen Docker (`/tsatool`): verifica sin
  conexión las evidencias guardadas (`verify-registration`, solo lectura) y hace una prueba manual
  contra la TSA (`probe -confirm`, consume un sello).
- Métricas de la TSA en `/metrics`: `tsa_requests_total`, `tsa_request_duration_seconds`,
  `tsa_errors_total` y `tsa_verification_failures_total`.

### Cambiado

- TMF (ISBECORE-463): al iniciar sesión con certificado, la organización de TMF se busca por su
  identificador fiscal y se actualiza si existe, o se crea si no existe. Ya no se borra y se vuelve
  a crear, de modo que no se pierden los datos añadidos fuera del certificado ni se reinicia su
  fecha de creación. La actualización también refresca `tradingName`.
- Peticiones a la TSA con timeout (30 s por defecto), nonce de 64 bits, sin reintentos ni
  redirecciones y con un límite de 1 MiB en la respuesta. El formato de la evidencia sellada no
  cambia: los sellos ya guardados siguen verificándose.
- El volcado de configuración del arranque oculta contraseñas, claves de API, tokens y secretos de
  clientes (`[REDACTED]`), y ya no se registran en los logs el token de Postmark ni la clave de la
  API de gestión.
- `/metrics` sirve en un único registro las métricas HTTP, las del runtime de Go, las del proceso y
  las de la TSA (antes las métricas del runtime documentadas no aparecían).
- Los pasos posteriores del flujo y la emisión de tokens exigen que CertAuth haya aceptado el
  certificado y que el flujo haya terminado.
- Cada intento de autenticación con certificado tiene una identidad estable: un intento nuevo o un
  login con wallet invalida el anterior, y una petición lenta de un intento antiguo ya no modifica
  el actual.
- La verificación del email queda vinculada al intento de autenticación; los pasos del contrato
  solo aceptan un email verificado en ese intento.
- El identificador de organización del contrato procede siempre del certificado (o de su aprobación).
- Al retirar una aprobación o caducar el certificado, su sesión SSO deja de reutilizarse y los
  procesos de autenticación abiertos no pueden continuar ni obtener tokens.
- Un certificado sin `organizationIdentifier` ni `serialNumber` y sin aprobación manual muestra el
  mensaje «Certificado no autorizado», en español y en inglés, que indica que la entidad no ha
  completado un proceso alternativo de KYB (Know Your Business) válido para la red. El detalle
  técnico queda en los logs.

### Seguridad

- Eliminadas las credenciales de la TSA que estaban escritas en el código (ISBECORE-478). Las
  variables `TSA_URL`, `TSA_USER` y `TSA_PASSWORD` se leían pero no se usaban.
- La verificación del sello de tiempo estaba desactivada; ahora es completa y falla de forma cerrada.
- Corregido el borrado y la recreación de organizaciones de TMF en producción en cada inicio de
  sesión con certificado.

### Requisitos de despliegue

1. **Copia de seguridad** del volumen `data/` (base de datos y contratos) y anotar la imagen
   desplegada.
2. **Variables TSA** en cada entorno, como variables de ejecución y secretas (no en la imagen ni en
   el repositorio): `TSA_URL` (endpoint confirmado con el proveedor para ese entorno), `TSA_USER` y
   `TSA_PASSWORD` (o sus variantes `_FILE`). Eliminar `TSA_CA_CERT_URL` o añadir
   `TSA_TRUST_ANCHOR_SHA256`.
3. **Endpoint de producción de la TSA.** Antes de desplegar en PRO hay que confirmar con DigitelTS
   el endpoint RFC 3161 de producción; no desplegar PRO con un endpoint sin confirmar.
4. **Orden de rotación de credenciales.** Desplegar esta versión con credenciales nuevas en
   DEV → PRE → PRO y solo después revocar las antiguas. Tras revocarlas, volver a 1.0.0 deja el
   onboarding sin sellado: la vuelta atrás debe hacerse hacia delante, corrigiendo la configuración
   de esta versión.
5. **Proxy mTLS.** El proxy inverso debe exigir el certificado de cliente en el handshake TLS,
   enviarlo siempre en `tls-client-certificate` a partir del handshake (nunca reenviar el valor
   recibido del cliente) y el puerto de CertSec solo debe ser accesible a través de él.
6. **Revisión de `approved_certificates`** (obligatoria antes de desplegar). Para cada fila: si ISBE
   acepta confiar en el certificado y revocarlo manualmente, volver a aprobarlo dejando constancia
   en `comment`; si no, borrar la fila. Procedimiento en el README («Manually approved certificates»).
7. **Migración de base de datos.** Al arrancar se añaden a `approved_certificates` las columnas
   `serial_number`, `given_name` y `surname` (nulas en las filas existentes). La migración no tiene
   vuelta atrás automática; las columnas no afectan a la versión 1.0.0.
8. **Comprobaciones tras desplegar.** En los logs de arranque deben aparecer el ancla de confianza
   de la TSA y `TSA service configured`, y ningún secreto en claro en el volcado de configuración.
   Ejecutar `/tsatool probe -confirm` una sola vez, `/tsatool verify-registration` sobre algún
   registro existente y un onboarding de prueba, y revisar `tsa_errors_total` y
   `tsa_verification_failures_total` en `/metrics`.

### Estado

- ISBECORE-636 (aprobación manual de certificados) se incluye en esta versión; su despliegue en PRO
  está pendiente.
- ISBEMAIN-110 (idioma homogéneo en el flujo de onboarding) e ISBEMAIN-115 (vista previa del contrato
  en PDF antes de firmar) **no están completadas** y pasan a la versión 1.2.0. Esta versión solo
  incluye mejoras parciales relacionadas: el mensaje de certificado no autorizado en ambos idiomas y
  la verificación del email vinculada al intento de autenticación y exigida en los pasos del
  contrato.

## [1.0.0]

Primera versión etiquetada.
