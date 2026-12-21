=== ES Football Bypass for Cloudflare ===
Contributors: dcarrero
Tags: cloudflare, dns, futbol, bypass, bloqueo-ip
Requires at least: 6.9
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 2.1.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html
Text Domain: es-football-bypass-for-cloudflare
Domain Path: /languages

Gestiona automáticamente Cloudflare durante los partidos de fútbol para evitar que los bloqueos masivos de IP afecten a sitios web legítimos en España.

== Description ==

ES Football Bypass for Cloudflare es un plugin de WordPress creado por David Carrero Fernandez-Baillo para ayudar a los propietarios de sitios web españoles a proteger sus webs legítimas del daño colateral provocado por los bloqueos masivos de IP ordenados durante los partidos de fútbol. El proyecto es de código abierto (GPLv2) y está disponible en GitHub: https://github.com/dcarrero/cf-football-bypass

El plugin monitoriza automáticamente los eventos de fútbol en España consultando hayahora.futbol y, en función del resultado, gestiona los registros DNS de Cloudflare para alternar entre los modos Proxied (CDN) y DNS Only. Así se evita que los visitantes legítimos se vean afectados por los bloqueos judiciales dirigidos contra el streaming pirata de fútbol.

= El problema =

En España, durante los partidos de fútbol, se aplican bloqueos masivos de IP por orden judicial para combatir el streaming pirata. Estos bloqueos afectan también a sitios web legítimos que no tienen nada que ver con el fútbol, provocando pérdidas de tráfico e ingresos.

= La solución =

Cuando se detecta fútbol:
- Desactiva automáticamente el proxy de Cloudflare en los registros DNS seleccionados
- Tu web pasa a modo DNS Only, evitando las IPs de Cloudflare potencialmente bloqueadas
- Tras el periodo de enfriamiento configurado, vuelve a activar el proxy de Cloudflare automáticamente

= Dos modos de interfaz: Simple y Avanzado =

Desde la versión 1.9.6 el plugin incluye dos modos de interfaz que puedes cambiar desde Configuración → Modo de interfaz:

- **Simple** (por defecto en instalaciones nuevas, recomendado para agencias y sitios de clientes): muestra solo lo imprescindible. Estado de bloqueo, botones manuales de proxy ON/OFF, avisos por email básicos ante cambios de estado, credenciales de Cloudflare, comportamiento del bypass y opciones de desinstalación. La pestaña de logs, el panel de diagnóstico del feed, el umbral de obsolescencia, la retención de logs y el token de cron externo quedan ocultos para reducir ruido a usuarios no técnicos. Los logs se siguen escribiendo en disco — siempre puedes cambiar a Avanzado si necesitas diagnosticar algo.
- **Avanzado** (por defecto al actualizar desde versiones anteriores): muestra todo, incluyendo el panel completo de diagnóstico del feed, la pestaña de logs, la consola técnica y las opciones avanzadas. Ideal para desarrolladores, usuarios avanzados o cuando necesitas diagnosticar comportamiento o configurar un cron desde el servidor.

Existe también una subpágina independiente "¿Hay fútbol ahora?" que simplemente responde SÍ o NO según el feed público, con una nota breve sobre la fuente de los datos. Perfecto para compartir el enlace con un cliente final que solo quiere saber si hay bloqueos activos ahora mismo.

= Funcionalidades clave =

Automatización completa
- Monitorización automática cada X minutos (configurable de 5 a 60 min)
- Activación y desactivación automática del bypass
- Sistema de cron de WordPress integrado

Soporte de doble autenticación de Cloudflare
- Global API Key (tradicional)
- API Token con permisos específicos (más seguro)

Control granular
- Selección específica de registros DNS (A, AAAA y CNAME)
- Duración del bypass configurable (60-600 minutos)
- Intervalo de enfriamiento personalizable tras desactivar Cloudflare
- Control manual para casos especiales

Panel de control informativo
- Estado del fútbol en tiempo real
- Última comprobación realizada
- Estado del bypass (activo/inactivo)

Herramientas adicionales
- Botón de prueba de conexión con Cloudflare
- Comprobación manual del estado del fútbol
- Botones de activación/desactivación manual
- Registro detallado para depuración y auditoría
- Endpoint protegido para cron externo

== Installation ==

1. Descarga e instalación
   - Descarga el archivo zip del plugin
   - Extráelo (o sube la carpeta resultante) a `wp-content/plugins/es-football-bypass-for-cloudflare/`
   - Ve al escritorio de WordPress > Plugins > ES Football Bypass for Cloudflare > Activar

2. Configuración de Cloudflare
   - Ve a ES Football Bypass > Configuración
   - Selecciona el tipo de autenticación (Global API Key o API Token)
   - Introduce tus credenciales de Cloudflare
   - Añade el Zone ID de tu dominio

3. Configuración del plugin
   - Establece el intervalo de comprobación (recomendado: 15 minutos)
   - Ajusta el intervalo de enfriamiento tras desactivar Cloudflare (por defecto: 60 minutos)
   - Pulsa "Probar conexión y cargar DNS"
   - Selecciona los registros DNS que quieres gestionar
   - Guarda la configuración

= Cómo obtener las credenciales de Cloudflare =

Para Global API Key:
1. Ve a Cloudflare > Mi Perfil > API Tokens
2. En "API Keys", copia tu "Global API Key"
3. También necesitarás el email de tu cuenta

Para API Token (recomendado):
1. Ve a Cloudflare > Mi Perfil > API Tokens
2. Pulsa "Create Token"
3. Usa la plantilla "Custom"
4. Permisos necesarios:
   - Zone:Read (para leer información de la zona)
   - DNS:Read (para listar los registros DNS)
   - DNS:Edit (para modificar el estado del proxy)

== External Services ==

Este plugin se conecta a los siguientes servicios externos:

= hayahora.futbol =
El plugin consulta periódicamente el endpoint https://hayahora.futbol/estado/data.json para comprobar si hay bloqueos de IP activos durante eventos de fútbol en España. Esta consulta se ejecuta automáticamente según el intervalo de cron configurado (por defecto: cada 15 minutos) y también puede dispararse manualmente desde el panel de administración.
- Datos enviados: una petición HTTP GET con la URL home del sitio en la cabecera User-Agent. No se transmite ningún dato personal ni de visitantes.
- URL: https://hayahora.futbol/
- Sobre el servicio y privacidad: https://hayahora.futbol/#sobre-los-bloqueos
- Términos de uso: el servicio es gratuito, de código abierto, y no recopila datos personales de los usuarios del plugin ni de sus visitantes.
- Confianza: el plugin actúa según lo que publica este feed. Si el feed marcara bloqueos que no existen, los registros seleccionados pasarían a DNS Only y la IP de tu servidor quedaría visible en el DNS mientras dure el bypass. El plugin lo limita con HTTPS, el número mínimo de ISP afectados, el umbral de obsolescencia y el cooldown, y siempre puedes volver a activar el proxy a mano.

= API de Cloudflare =
El plugin utiliza la API oficial de Cloudflare (https://api.cloudflare.com/client/v4/) para leer los registros DNS y alternar el estado del proxy (Proxied/DNS Only) en los registros seleccionados. Requiere las credenciales de API que tú proporcionas en los ajustes del plugin. Las credenciales se almacenan en la base de datos de WordPress y se envían vía cabeceras HTTPS a Cloudflare.
- Datos enviados: credenciales de API (en cabeceras), modificaciones de registros DNS (record ID, estado proxied y TTL automático).
- URL: https://api.cloudflare.com/
- Términos del servicio: https://www.cloudflare.com/terms/
- Política de privacidad: https://www.cloudflare.com/privacypolicy/

= Servicios de detección de IP del servidor =
El plugin detecta la dirección IP de salida de tu servidor (mostrada en la página de Ajustes) consultando tres servicios públicos. Solo se devuelve la IP propia del servidor; no se transmite ningún dato personal ni de visitantes. Los resultados se cachean durante 1 hora.
- https://api.ipify.org/ - Proporcionado por ipify. Política de privacidad: https://www.ipify.org/
- https://checkip.amazonaws.com/ - Proporcionado por Amazon Web Services. Política de privacidad: https://aws.amazon.com/privacy/
- https://icanhazip.com/ - Proporcionado por Cloudflare. Política de privacidad: https://www.cloudflare.com/privacypolicy/

= Enlaces de afiliado =
La página de Operación del plugin incluye enlaces de afiliado claramente marcados con "(aff)" a servicios de VPN y herramientas de seguridad. Estos enlaces son opcionales y no afectan al funcionamiento del plugin.

== Frequently Asked Questions ==

= ¿Es seguro usar este plugin? =
Sí. El plugin solo modifica el estado del proxy de Cloudflare (Proxied/DNS Only) en los registros que selecciones. No borra ni modifica el contenido de los registros DNS.

= ¿Qué pasa si falla la detección del fútbol? =
En caso de error al consultar hayahora.futbol, el plugin asume por seguridad que NO hay fútbol, manteniendo el estado actual sin hacer cambios.

= ¿Puedo usarlo con cualquier proveedor de DNS? =
No, este plugin está diseñado específicamente para funcionar con Cloudflare. Tus DNS deben estar gestionados por Cloudflare.

= ¿Y si Cloudflare no aplica el cambio? =
Tras pedir un cambio, el plugin vuelve a leer los registros para confirmarlo. Si alguno no está en el estado solicitado lo intenta una segunda vez, y si también falla muestra un aviso en el escritorio, lo anota en el log y, con los avisos por email activados, te envía una alerta, que se repite cada 6 horas mientras dure el fallo. Lo sigue intentando en cada comprobación. Si un registro se borró y se creó de nuevo en Cloudflare, el plugin lo localiza por nombre y tipo cuando solo hay una coincidencia posible.

= ¿Afecta al SEO de mi web? =
No debería afectar negativamente al SEO. El plugin solo cambia temporalmente si tu sitio pasa o no por el proxy de Cloudflare. El contenido y las URLs permanecen iguales.

= ¿Qué pasa si desactivo el plugin durante un bypass activo? =
Al desactivar el plugin se ejecuta automáticamente una función que vuelve a activar el proxy de Cloudflare en todos los registros seleccionados.

= ¿Puedo controlar el bypass manualmente? =
Sí, el plugin incluye botones para:
- Comprobar manualmente el estado del fútbol
- Forzar la activación/desactivación del bypass
- Probar la conexión con Cloudflare

= ¿Qué tipos de registros DNS están soportados? =
Actualmente soporta registros A, AAAA y CNAME, que son los más comunes y los más afectados por los bloqueos de IP.

= ¿Cómo funciona el sistema de cron? =
Consulta la sección "Cron y Automatización" para más detalles sobre wp_cron, el endpoint externo y las recomendaciones de configuración.

== Cron and Automation ==

= ¿Cómo funciona el sistema de cron? =
El plugin utiliza el cron interno de WordPress (wp_cron), que se ejecuta cuando hay visitas en el sitio web. Esto suele ser suficiente para la mayoría de sitios.

= ¿Y si mi sitio tiene poco tráfico y el cron no se ejecuta con regularidad? =
Ve a ES Football Bypass > Configuración y copia el token de la sección "Cron externo". Con ese token puedes configurar un cron real de servidor:

*/15 * * * * curl -s "https://tudominio.com/wp-cron.php?cfbcolorvivo_cron=1&token=TU_TOKEN_AQUI" > /dev/null 2>&1

Puedes regenerar el token borrando el campo y guardando los ajustes (se creará uno nuevo). Este endpoint solo ejecuta la comprobación del plugin, sin depender de las visitas. Está siempre disponible y solo atiende las peticiones que llevan el token, así que no se puede apagar: si no lo usas, basta con no compartir la URL.

El token va en la URL, así que puede quedar en los logs de acceso del servidor web, de un proxy o de Cloudflare. Quien lo tenga solo puede lanzar la misma comprobación que hace el cron; no puede cambiar ajustes ni elegir qué registros se conmutan. Si crees que se ha filtrado, regenéralo y actualiza tu crontab.

= ¿Qué es el "Intervalo tras desactivar Cloudflare"? =
Es el tiempo de espera (por defecto 60 minutos) que el plugin respeta antes de comprobar si Cloudflare se puede reactivar tras detectar un bloqueo. Durante este periodo, el proxy se mantiene en modo "DNS Only" aunque el JSON deje de marcar el dominio, evitando ciclos rápidos de activación/desactivación.

= ¿Cómo verifico que el cron funciona correctamente? =
En la pestaña Operación, pulsa "Diagnóstico WP-Cron" para ver la próxima ejecución y el resultado de la última comprobación. También puedes revisar los logs integrados.

== Abilities API ==

Desde la 2.0.0 el plugin registra cinco abilities mediante la Abilities API de WordPress (WordPress 6.9 o superior), bajo la categoría `es-football-bypass`. Esto permite que la REST API, los servidores MCP y los agentes de IA consulten el estado de bloqueos y operen el bypass sin pasar por el escritorio.

Todas las abilities exigen la capacidad `manage_options`, declaran JSON Schema de entrada y salida, y llevan anotaciones readonly/destructive/idempotent para que los clientes sepan qué es seguro invocar.

= Métodos HTTP en REST =
WordPress deduce el método HTTP de las anotaciones de cada ability, así que los clientes REST deben usar el verbo correcto (los clientes MCP invocan las abilities por nombre y no se ven afectados):

* `get-status` y `list-dns-records` son `readonly`, así que se sirven por **GET**, con la entrada como parámetros de consulta (`?input[type]=A`).
* `set-managed-records` y `run-check` se sirven por **POST**, con la entrada en el cuerpo JSON (`{"input": {...}}`).
* `set-proxy` está anotada como `destructive`, así que se sirve por **DELETE**. Pasa su entrada como parámetros de consulta (`?input[mode]=off`): en las peticiones DELETE no se lee el cuerpo JSON.

= es-football-bypass/get-status =
Solo lectura. Devuelve si hay bloqueos de IPs activos ahora mismo, si este sitio resuelve a una IP bloqueada, si el bypass está actuando, las IPs resueltas, cuántos registros se gestionan, si Cloudflare confirmó el último estado solicitado (`proxy_confirmed`) y las marcas de tiempo de la última comprobación y del feed.

= es-football-bypass/list-dns-records =
Solo lectura. Devuelve los registros DNS en caché con su estado de proxy y si el plugin los gestiona. Entrada opcional: `type` (`A`, `AAAA` o `CNAME`) y `managed_only`.

= es-football-bypass/set-managed-records =
Sustituye la lista de registros que el plugin puede conmutar. Entrada: `record_ids` (array de IDs de registro de Cloudflare). Los IDs que no existan en la zona se devuelven en `ignored_ids`. Pasa un array vacío para que el plugin no toque el DNS en absoluto.

= es-football-bypass/run-check =
Ejecuta la misma comprobación que el cron: descarga el feed de hayahora.futbol y aplica la política de bypass, que puede conmutar los registros gestionados.

= es-football-bypass/set-proxy =
Fuerza los registros gestionados a Proxied (CDN) o DNS Only. Entrada: `mode` (`on` u `off`). Va anotada como destructiva, porque cambia el DNS real en Cloudflare. Devuelve error si no hay registros gestionados o faltan las credenciales de Cloudflare.

Forzar el proxy con `set-proxy` o con los botones manuales es una acción puntual: no cambia `bypass_active`, y la siguiente comprobación vuelve a aplicar la política automática. Si hay bloqueos, un Proxy ON forzado vuelve a DNS Only; si no los hay, un Proxy OFF forzado vuelve a activarse.

== Logs and Auditing ==

= ¿Dónde puedo ver el historial de acciones? =
En el menú ES Football Bypass for Cloudflare > Logs. Muestra las últimas ejecuciones automáticas (cron interno o externo) y las acciones manuales con fecha, detalle y usuario. De entrada lista solo los cambios de proxy y las incidencias, con el estado solicitado y el confirmado de cada registro; "Todos los eventos" muestra cada comprobación. El menú está disponible en modo Avanzado.

= ¿Puedo desactivar el registro de logs? =
Sí. En ES Football Bypass > Configuración puedes desactivar el registro o ajustar los días de retención (mínimo 1). Los logs se guardan en el directorio uploads, en `es-football-bypass-for-cloudflare/logs/`, protegidos con .htaccess.

= ¿Cómo verifico que el cron funciona correctamente? =
Puedes comprobar si está programado en Herramientas > Salud del sitio > Información > Eventos programados, buscando el evento 'cfbcolorvivo_check_football_status'. También puedes revisar los logs de errores de WordPress, donde el plugin registra todas sus acciones.

== Screenshots ==

1. Página de Configuración: modo de interfaz Simple o Avanzado, tipo de autenticación y credenciales de Cloudflare, IP de salida del servidor, comportamiento del bypass (intervalo de comprobación, enfriamiento, opción "Forzar Proxy OFF durante fútbol", mínimo de ISPs con bloqueo), avisos por email y opciones de desinstalación.
2. Página de Operación: estado de los bloqueos según hayahora.futbol y los registros DNS que gestiona el plugin, con filtros por tipo, botones de selección rápida y el estado del proxy de cada registro, además de las acciones manuales (comprobar bloqueos, forzar Proxy OFF u ON).
3. Página "¿Hay fútbol ahora?": respuesta rápida de sí o no sobre si hay bloqueos de IPs de La Liga activos, con la hora de la última actualización del feed y los ISPs afectados.

== Changelog ==

= 2.1.1 =
* NUEVO: La alerta de fallo se repite cada 6 horas mientras dure (filtro `cfbcolorvivo_failure_reminder_seconds`, 0 para enviarla una sola vez)
* NUEVO: Las páginas del plugin avisan cuando la última comprobación automática lleva retraso
* FIX: WP-Cron, el cron externo y los botones manuales ya no pueden cambiar el proxy a la vez. La segunda operación se omite o responde que hay otra en curso
* REFUERZO: Las peticiones a Cloudflare no siguen redirecciones, así que las credenciales nunca se envían a otra dirección
* REFUERZO: Una lectura de los registros DNS se descarta si no cuadra con el total que anuncia Cloudflare

= 2.1.0 =
* FIX: El bypass se marca como activo, y se envía su email, solo cuando Cloudflare confirma el cambio. Antes, un cambio rechazado o un registro que ya no existía se daban por buenos
* FIX: El historial muestra el estado confirmado por Cloudflare tras el cambio, no el anterior
* FIX: Una lectura fallida o incompleta de los registros de Cloudflare ya no sustituye la lista guardada
* FIX: Un registro seleccionado que falta en Cloudflare ya no desaparece de la selección sin aviso; se muestra como no encontrado
* FIX: Las fechas del feed de bloqueos y de la próxima comprobación se muestran en la zona horaria del sitio, no en UTC
* NUEVO: Los registros borrados y creados de nuevo en Cloudflare se recuperan solos por nombre y tipo cuando hay una única coincidencia posible
* NUEVO: Los cambios se verifican en Cloudflare con un segundo intento, y un fallo persistente genera una alerta por email y un aviso en el escritorio
* NUEVO: La página de Logs se abre con una vista de cambios de proxy e incidencias de todo el periodo de retención
* NUEVO: Las abilities `get-status` y `run-check` devuelven `proxy_confirmed`
* CAMBIO: Los cambios de proxy se envían con PATCH y solo con los campos del proxy, así que el resto del registro DNS no se toca
* CAMBIO: Sin registros DNS seleccionados, el plugin ya no marca el bypass como activo ni envía emails

= 2.0.3 =
* FIX: El ajuste de cron externo decía que dejar el token vacío desactivaba el endpoint, pero un campo vacío genera un token nuevo. El texto explica ahora que el endpoint está siempre disponible y solo atiende peticiones con el token
* REFUERZO: El `.htaccess` que protege la carpeta de logs usa ahora la sintaxis de Apache 2.4 (`Require all denied`) y mantiene la de Apache 2.2 como alternativa. El fichero que dejaron las versiones anteriores se reescribe solo
* DOCS: El readme explica que el token del cron puede quedar en los logs de acceso y cómo limita el plugin la confianza en el feed de hayahora.futbol
* DOCS: Rutas de menú actualizadas al menú propio del plugin

= 2.0.2 =
* FIX: Activar el plugin ya no provoca un error fatal cuando hay otra copia activa en una carpeta distinta, como una instalación antigua desde GitHub. La segunda copia se detiene y muestra un aviso para desactivar la otra, y después toma el relevo
* FIX: La comprobación programada se restaura si falta con el plugin activo

= 2.0.1 =
* REFUERZO: El feed de estado se descarga con `wp_safe_remote_get()`, de modo que se rechazan las direcciones internas, y su tamaño se limita a 20 MB (filtro `cfbcolorvivo_feed_max_bytes`). Una respuesta mayor se descarta y se sigue usando la copia local
* REFUERZO: Un token nuevo de cron externo puesto a mano debe tener al menos 16 caracteres. Los tokens ya guardados siguen funcionando
* I18N: Abilities traducidas al español, catalán, euskera, francés y gallego
* DOCUMENTACIÓN: Forzar el proxy a mano no cambia `bypass_active`, y la siguiente comprobación vuelve a aplicar la política
* INTERNO: Acciones de GitHub fijadas a commits exactos

= 2.0.0 =
* NUEVO: Soporte de la Abilities API (WordPress 6.9+). El plugin registra cinco abilities en la categoría "ES Football Bypass", de modo que la REST API, los servidores MCP y los agentes de IA pueden operar el bypass sin pasar por el escritorio: `get-status`, `list-dns-records`, `set-managed-records`, `run-check` y `set-proxy`
* NUEVO: `es-football-bypass/get-status` — si hay bloqueos de IPs activos, si este sitio resuelve a una IP bloqueada y si el bypass está actuando ahora mismo
* NUEVO: `es-football-bypass/list-dns-records` — los registros DNS en caché con su estado de proxy y si el plugin los gestiona, con filtro por tipo de registro o solo los gestionados
* NUEVO: `es-football-bypass/set-managed-records` — sustituye la lista de registros que el plugin puede conmutar; los IDs que no existan en la zona de Cloudflare se devuelven como ignorados
* NUEVO: `es-football-bypass/run-check` — ejecuta la misma comprobación que el cron y aplica la política de bypass
* NUEVO: `es-football-bypass/set-proxy` — fuerza los registros gestionados a Proxied (CDN) o DNS Only. Va anotada como destructiva para que los clientes pidan confirmación, y devuelve un error claro si no hay registros gestionados o falta la configuración de Cloudflare
* Todas las abilities exigen la capacidad `manage_options`, declaran JSON Schema de entrada y salida, y llevan anotaciones readonly/destructive/idempotent para que los agentes sepan qué es seguro invocar
* NUEVO: Filtros `cfbcolorvivo_site_domain` y `cfbcolorvivo_is_local_domain`, para que una copia de staging, una instalación tras proxy inverso o una previsualización en WordPress Playground puedan desbloquear la página de Operación y comprobarse contra el dominio de producción
* CORRECCIÓN: El aviso de "Cambios sin guardar" se veía nada más cargar la página, sin haber tocado nada: la hoja de estilos anulaba el atributo `hidden`
* CORRECCIÓN: Agotamiento de memoria de PHP al procesar el feed de estado. El feed (unos 5 MB, 50 MB una vez decodificado) se decodificaba hasta tres veces seguidas y todas las copias seguían en memoria hasta el final; una cuarta decodificación en la página de Operación solo leía una fecha. Ahora se decodifica una vez y el pico de memoria baja a un tercio aproximadamente. Gracias a joserikko por el aviso
* CORRECCIÓN: Tras una comprobación automática, la caché de registros DNS conservaba el estado del proxy anterior al cambio, de modo que la página de Operación y `list-dns-records` podían mostrar lo contrario de lo que había en Cloudflare hasta el siguiente refresco
* CORRECCIÓN: Al desinstalar se borra por completo la carpeta de logs; quedaba un fichero `.htaccess` oculto
* COMPATIBILIDAD: La versión mínima de WordPress sube a 6.9, que es donde llegó la Abilities API. Los sitios con versiones anteriores se quedan en la 1.9.8, que ya incluye la corrección de la selección de registros DNS
* INTERNO: La lógica de "Forzar Proxy ON/OFF" pasa a ser común entre las acciones AJAX del escritorio y las abilities, así ambas siguen exactamente el mismo camino contra Cloudflare

= 1.9.8 =
* CORRECCIÓN: Desmarcar un registro DNS no tenía ningún efecto — la selección se leía del atributo HTML `checked` en lugar del estado real de la casilla, así que todos los registros seguían seleccionados y las acciones manuales se aplicaban a la zona entera. Reportado por usuarios; si habías reducido la selección, revísala después de actualizar
* NUEVO: Botón explícito "Guardar selección", para elegir qué registros gestiona el plugin sin tener que lanzar una acción contra Cloudflare. Aparece un aviso de "Cambios sin guardar" cuando la selección no coincide con la guardada
* NUEVO: Filtros por tipo de registro (A / AAAA / CNAME) y botones de marcado rápido ("Solo A", "A + AAAA", "Todo lo visible", "Desmarcar") — es la forma de decirle al plugin que gestione solo los registros A e ignore los CNAME
* NUEVO: Casilla de marcar todo en la cabecera de la tabla, contador "X de Y registros seleccionados" en vivo, etiquetas por registro para tu propio dominio y para los que Cloudflare no puede proxiar, y estados legibles "Proxied (CDN)" / "DNS Only"
* UX: Botones de la página de Operación reagrupados en pasos numerados — "1. Registros DNS" (Guardar selección, Recargar desde Cloudflare) y "2. Acciones manuales" (Comprobar bloqueos, Forzar Proxy OFF/ON). El diagnóstico de WP-Cron pasa junto al resto de herramientas de diagnóstico en modo Avanzado
* CORRECCIÓN: En modo Simple el resultado de las acciones se escribía en un elemento oculto, así que parecía que los botones no hacían nada. Ahora los mensajes de progreso y resultado se ven en ambos modos
* CORRECCIÓN: Forzar Proxy ON/OFF sin nada seleccionado ahora explica qué hacer en lugar de fallar en silencio, y el diálogo de confirmación indica cuántos registros se van a cambiar
* CORRECCIÓN: Los IDs de registros que ya no existen en la zona de Cloudflare se descartan de la selección guardada en lugar de conservarse indefinidamente
* COMPATIBILIDAD: Probado con WordPress 7.1 (el plugin no usa jQuery ni jQuery UI, así que la actualización a jQuery UI 1.14.2 de 7.1 no le afecta)

= 1.9.7 =
* SEGURIDAD: El nombre del fichero de log incluye ahora un secreto aleatorio por sitio, de modo que la URL del log no es adivinable en servidores donde se ignora el .htaccess del directorio (nginx, LiteSpeed). Los logs existentes se migran automáticamente al nuevo nombre en la primera escritura. Las IPs registradas siguen anonimizadas (RGPD)
* RENDIMIENTO: La página de Operación ya no hace llamadas HTTP bloqueantes redundantes en cada carga — la descarga del feed de hayahora.futbol y la sincronización DNS con Cloudflare se limitan (una vez por minuto por defecto; configurable con los filtros cfbcolorvivo_feed_fetch_throttle_seconds y cfbcolorvivo_oppage_dns_throttle_seconds). Las acciones "Probar conexión", "Actualizar IPs" y "Borrar caché local" siguen forzando un refresco inmediato

= 1.9.6 =
* NUEVO: Subpágina "¿Hay fútbol ahora?" bajo Operación — un panel de estado con un SÍ/NO grande basado en el feed de hayahora.futbol, con una nota breve sobre la fuente de los datos. Pensado para que usuarios no técnicos puedan comprobar de un vistazo si hay bloqueos activos de La Liga
* NUEVO: Campo opcional "Destinatario de los avisos" — déjalo vacío para usar el email del administrador del sitio (por defecto), o pon otra dirección para dirigir las notificaciones a un buzón de soporte o al cliente final
* UX: Página de Configuración reorganizada en secciones más claras: Modo de interfaz, Credenciales Cloudflare, Comportamiento del bypass (con "Forzar Proxy OFF durante fútbol" ahora arriba del todo), Avisos por email, Al desinstalar y Opciones avanzadas (solo visibles en modo Avanzado)
* UX: Las opciones técnicas (Umbral de obsolescencia, Registro de acciones, Retención de logs, Token de cron externo) se agrupan ahora en "Opciones avanzadas" y quedan ocultas en modo Simple para reducir ruido en sitios de clientes
* UX: La etiqueta del modo "Avanzado" menciona ahora explícitamente la configuración del cron para que sea fácil encontrar esa sección
* I18N: El plugin ahora llama a load_plugin_textdomain() para que los ficheros .mo incluidos en /languages/ se carguen cuando se instala el plugin desde el zip de release (antes solo se aplicaban las traducciones publicadas en translate.wordpress.org)
* I18N: Los cinco idiomas incluidos (es_ES, ca, eu, fr_FR, gl_ES) están ahora al 100% de cobertura — las traducciones asistidas por máquina para ca/eu/fr_FR/gl_ES se irán puliendo por la comunidad de GlotPress con el tiempo

= 1.9.5 =
* NUEVO: Panel de diagnóstico del feed en la página de Operación (edad y tamaño del data.json local, estado de la última descarga remota, número de IPs con bloqueo activo)
* NUEVO: Botón "Borrar caché local (data.json)" para forzar una nueva descarga limpia en la siguiente comprobación
* NUEVO: Ajuste de umbral de obsolescencia (1-72h, por defecto 6h) — los estados "bloqueado" cuyo último stateChange sea anterior a este plazo se tratan como no bloqueados, evitando que registros huérfanos mantengan el bypass activo indefinidamente. Sobrescribible vía filtro cfbcolorvivo_stale_threshold_seconds
* NUEVO: Ajuste "ISPs mínimos con bloqueo" (1-20, por defecto 2) — el bypass general solo se activa cuando al menos N proveedores distintos reportan bloqueos a la vez, reduciendo falsos positivos por incidentes aislados de un solo ISP. Si el feed no publica información por ISP, se mantiene el comportamiento clásico. Sobrescribible vía filtro cfbcolorvivo_min_isps_blocked
* NUEVO: El panel de diagnóstico del feed ahora lista los ISPs con bloqueos activos e indica si superan el umbral configurado
* NUEVO: Notificaciones por email opcionales al administrador cuando el bypass se activa/desactiva automáticamente, con throttle de 2 minutos para evitar ráfagas. Desactivadas por defecto. Sobrescribible vía filtro cfbcolorvivo_email_throttle_seconds
* NUEVO: Ajuste de modo de interfaz — "Simple" oculta el panel de diagnóstico, la pestaña de logs y la consola técnica para usuarios no técnicos, dejando solo el estado de bloqueo y los botones manuales de proxy ON/OFF. "Avanzado" muestra todo como antes. Las nuevas instalaciones arrancan en Simple; al actualizar desde 1.9.x o anteriores se mantiene la experiencia Avanzada automáticamente
* NUEVO: La configuración del cron externo muestra ahora la URL completa a consultar y un ejemplo de línea crontab lista para copiar, usando tu intervalo de comprobación actual
* NUEVO: Ajuste "Eliminar datos al desinstalar" — desmárcalo para conservar configuración, credenciales y logs entre reinstalaciones. El hook de cron y los transients efímeros se limpian siempre independientemente de este ajuste
* SEGURIDAD: Cabecera Update URI añadida para que las actualizaciones solo provengan de WordPress.org (previene el secuestro del slug desde fuentes externas)
* RENDIMIENTO: get_settings() memoizado por petición, evitando normalizar repetidamente en la misma carga de página
* FIX: Se registra en el log cuando dns_get_record() falla para el dominio del sitio
* FIX: Los errores al parsear DateTime al comparar lastUpdate ahora se registran en lugar de silenciarse
* FIX: Aviso en el log cuando el JSON de hayahora.futbol tiene una estructura inesperada (sin lastUpdate ni claves de IPs conocidas)
* CÓDIGO: El parseo de stateChanges, antes duplicado en tres lugares, se ha refactorizado en un solo helper latest_state_from_changes()
* UI: Eliminada la opción "Reset settings" — desinstalar el plugin (con "Eliminar datos al desinstalar" marcado, que es lo predeterminado) deja la configuración igual de limpia y evita duplicar la acción destructiva

= 1.9.2 =
* I18N: Idioma fuente refactorizado al inglés (antes era castellano), alineado con la convención de traducción de WordPress.org
* I18N: Nuevo es_ES.po con el 100% de las traducciones al castellano incluidas (sin cambios funcionales para los usuarios en castellano)
* I18N: Traducciones de ca, eu, fr_FR y gl_ES completadas al 100% (23 cadenas nuevas añadidas)
* I18N: Eliminado en_US.po (el idioma fuente ya ES el inglés, ya no es necesario)
* I18N: .pot regenerado desde el código actual con msgids en inglés y referencias de línea correctas
* DOCS: Cabecera Description del plugin reescrita en inglés para coincidir con el nuevo idioma fuente

= 1.9.1 =
* FIX: Text domain cambiado para coincidir con el nuevo slug de WP.org (es-football-bypass-for-cloudflare)
* FIX: Todas las rutas de fichero ahora usan wp_upload_dir() en lugar de WP_CONTENT_DIR hardcodeado
* FIX: Operaciones de fichero migradas a la API WP_Filesystem (no más file_put_contents)
* FIX: register_setting() usa el formato correcto de array con sanitize_callback
* FIX: Saneamiento más estricto para selected_records, bypass_blocked_ips y campos de estado
* FIX: El JavaScript inline ya no usa interpolación PHP, usa datos de wp_localize_script
* FIX: El directorio de datos del plugin se ha renombrado a es-football-bypass-for-cloudflare en uploads
* FIX: Campo Contributors corregido en readme.txt
* DOCS: Sección External services actualizada con enlaces de información de hayahora.futbol

= 1.9.0 =
* RENAME: Plugin renombrado de "CF Football Bypass" a "ES Football Bypass for Cloudflare" (cumplimiento de marcas registradas en WordPress.org)
* DOCS: Sección External services ampliada con la documentación de los servicios de detección de IP del servidor
* DOCS: Detalles de privacidad y transmisión de datos mejorados para todos los servicios externos

= 1.8.6 =
* CODE: Cumplimiento completo de WordPress Coding Standards (PHPCS): tabs, espaciado, condiciones Yoda, variables snake_case, comentarios PHPDoc
* UX: La versión del plugin ahora se muestra en todas las páginas del plugin (Operación, Ajustes, Logs)
* I18N: Todas las cadenas hardcodeadas en español restantes envueltas en __() para traducciones consistentes
* CODE: Operadores ternarios cortos reemplazados por ternarios completos según los estándares de WP
* CODE: Las llamadas a in_array() ahora usan modo estricto
* CODE: Refactorizados los patrones de asignación dentro de condición

= 1.8.5 =
* NEW: Soporte para Cloudflare Account-owned API Tokens (además de los User API Tokens y la Global API Key)
* NEW: Campo Account ID mostrado cuando se selecciona Account Token
* UX: El selector de tipo de autenticación ofrece ahora tres opciones: Global API Key, User Token, Account Token
* UX: Los campos de email y Account ID se muestran/ocultan dinámicamente según el tipo de autenticación seleccionado

= 1.8.2 =
* NEW: Detección de la IP de salida del servidor mostrada en Ajustes para ayudar a restringir el API Token de Cloudflare por IP
* UX: La IP se cachea durante 1 hora y se detecta desde varias fuentes para mayor fiabilidad

= 1.8.1 =
* SECURITY: La comparación del token de cron externo ahora usa hash_equals() para prevenir ataques de timing
* PERFORMANCE: La poda de logs se limita a una vez al día en lugar de en cada evento de log
* UX: Diálogos de confirmación antes de las acciones destructivas (Force OFF, Force ON, Reset)
* UX: Los botones de acción se desactivan durante las operaciones AJAX para prevenir doble clic
* UX: Detección de entorno local con aviso amigable en la página de Operación
* CODE: Añadido uninstall.php para limpieza completa al desinstalar (WP_Filesystem)
* CODE: Reemplazado current_time('timestamp') (deprecado) por time() (WP 5.3+)

= 1.8.0 =
* IMPROVEMENT: Cambiados todos los prefijos de cfb_ a cfbcolorvivo_ para evitar conflictos con otros plugins
* IMPROVEMENT: Cambiados todos los identificadores CSS/JS de cfb- a cfbcolorvivo- para mayor unicidad
* CODE: Opción de ajustes renombrada a cfbcolorvivo_settings
* CODE: Hook de cron renombrado a cfbcolorvivo_check_football_status
* CODE: Directorio de logs renombrado a cfbcolorvivo-logs
* CODE: Todas las acciones AJAX, transients y filtros actualizados con el nuevo prefijo

= 1.7.1 =
* FIX: Corregido bug crítico en los checkboxes de configuración que impedía desmarcar opciones una vez activadas
* FIX: La opción "Forzar Proxy OFF durante fútbol" ahora puede desactivarse correctamente
* FIX: La opción "Registro de acciones" ahora puede desactivarse correctamente
* FIX: Mejorado el cumplimiento del código con las directrices de plugins de WordPress.org

= 1.7.0 =
* IMPROVEMENT: JavaScript ahora usa wp_enqueue_script() y wp_add_inline_script() según las directrices del directorio de WordPress.org
* IMPROVEMENT: Eliminados todos los bloques de script inline del código PHP
* IMPROVEMENT: Datos dinámicos pasados vía wp_localize_script() para una mejor separación del código
* IMPROVEMENT: Hook admin_enqueue_scripts implementado correctamente con filtrado por página
* CODE: Refactorización completa del sistema de assets de admin

= 1.6.0 =
* SECURITY: Fichero de log movido a wp-content/uploads/cfbcolorvivo-logs/ con protección .htaccess
* SECURITY: Anonimización de IPs en los logs para cumplimiento de RGPD
* SECURITY: Eliminados los operadores de supresión de errores (@) con comprobaciones explícitas
* SECURITY: Añadidos ficheros index.php para prevenir el listado de directorios
* IMPROVEMENT: Soporte completo de internacionalización (i18n) con el text domain cf-football-bypass
* IMPROVEMENT: Cabecera del plugin actualizada con todos los campos requeridos por WordPress.org
* IMPROVEMENT: Creación automática del directorio de logs con protección
* IMPROVEMENT: Mejor manejo de errores en la escritura de ficheros
* FIX: Sincronización de versión entre la cabecera del plugin y readme.txt

= 1.0.1 =
* Añadido soporte para API Token de Cloudflare
* Botón de control manual mejorado con confirmación
* Barra lateral con enlaces recomendados
* Correcciones menores de bugs
* Mejor manejo de errores y logs

= 1.0.0 =
* Versión inicial
* Monitorización automática de hayahora.futbol
* Gestión automática de registros DNS de Cloudflare
* Soporte de Global API Key
* Panel de administración
* Sistema de cron integrado

== Upgrade Notice ==

= 2.1.1 =
Evita comprobaciones simultáneas, repite la alerta de fallo cada 6 horas y avisa si las comprobaciones llevan retraso. No hace falta cambiar la configuración.

= 2.1.0 =
Corrige las falsas confirmaciones de "proxy desactivado": los cambios se verifican en Cloudflare, se reintentan y se avisa si fallan. Tras actualizar, comprueba en la página de Operación que ningún registro seleccionado aparece como no encontrado.

= 2.0.3 =
Aclara cómo funciona el endpoint de cron externo y actualiza la protección de la carpeta de logs para Apache 2.4. No hace falta cambiar la configuración.

= 2.0.2 =
Corrige el error fatal al activar cuando hay otra copia del plugin activa en una carpeta distinta. No hace falta cambiar la configuración.

= 2.0.1 =
Refuerzo de seguridad en la descarga del feed y el token de cron externo, además de las abilities traducidas. No hace falta cambiar la configuración.

= 2.0.0 =
Añade soporte de la Abilities API (WordPress 6.9+): cinco abilities permiten a la REST API, servidores MCP y agentes de IA consultar el estado de bloqueos y controlar el proxy de Cloudflare. La versión mínima de WordPress pasa a ser 6.9.

= 1.9.8 =
Corrección importante: desmarcar registros DNS no hacía nada, así que las acciones manuales se aplicaban a todos los registros de la zona. Añade botón "Guardar selección", filtros por tipo (Solo A / A + AAAA) y mejor feedback. Revisa tus registros seleccionados después de actualizar.

= 1.9.7 =
Release de hardening y rendimiento: nombre de fichero de log impredecible (protege los logs en nginx/LiteSpeed donde se ignora el .htaccess) y llamadas de red limitadas para que la página de Operación cargue sin peticiones bloqueantes redundantes. Recomendada para todos.

= 1.9.6 =
Release de UX: nueva página "¿Hay fútbol ahora?" con SÍ/NO rápido, destinatario de avisos por email configurable, y página de Configuración reorganizada en secciones (las Opciones avanzadas se ocultan en modo Simple).

= 1.9.5 =
Release mayor de calidad: modos de interfaz simple/avanzado (el simple oculta logs y diagnóstico técnico para sitios de clientes), notificaciones por email opcionales en cambios automáticos del bypass, umbral de obsolescencia y ISPs mínimos para reducir falsos positivos, panel de diagnóstico del feed, botón para borrar caché local, UI mejorada del cron externo y toggle "Eliminar datos al desinstalar". Los upgrades mantienen la experiencia Avanzada; las nuevas instalaciones arrancan en Simple.

= 1.9.2 =
Refactor i18n: idioma fuente cambiado a inglés (convención de WordPress.org). Los usuarios en castellano no notan ningún cambio (es_ES.po incluido al 100%). Traducciones de catalán, vasco, francés y gallego completadas.

= 1.9.1 =
Cumplimiento de la revisión de WP.org: text domain, rutas de fichero, WP_Filesystem, saneamiento y correcciones de escapado en JS. Ficheros de idioma renombrados para coincidir con el nuevo slug.

= 1.9.0 =
Plugin renombrado a "ES Football Bypass for Cloudflare" para cumplir con las marcas registradas de WordPress.org. Documentación de servicios externos ampliada.

= 1.8.6 =
Release de calidad de código: cumplimiento completo de WordPress Coding Standards, versión del plugin mostrada en todas las páginas, y consistencia mejorada de i18n.

= 1.8.5 =
Nuevo: Soporte para Cloudflare Account-owned API Tokens. Ahora puedes usar tokens de Manage Account > Account API Tokens además de tokens de usuario y la Global API Key.

= 1.8.2 =
Nuevo: Muestra la IP de salida del servidor en Ajustes para que puedas restringir tu API Token de Cloudflare a esa IP por seguridad adicional.

= 1.8.1 =
Mejoras de seguridad y usabilidad: comparación de tokens segura ante timing, diálogos de confirmación, anti doble clic, detección de entorno local, y limpieza correcta al desinstalar.

= 1.8.0 =
Actualización de prefijos: todos los prefijos internos cambiados de cfb_ a cfbcolorvivo_ para evitar conflictos entre plugins. Los ajustes existentes se migrarán automáticamente.

= 1.7.1 =
Corrección importante: los checkboxes de configuración funcionan correctamente. Actualización recomendada si usas la opción "Forzar Proxy OFF durante fútbol".

= 1.7.0 =
Cumplimiento de las directrices de WordPress.org: JavaScript ahora se carga correctamente usando wp_enqueue_script() y wp_add_inline_script() en lugar de bloques de script inline.

= 1.6.0 =
Versión preparada para el directorio de WordPress.org. Incluye importantes mejoras de seguridad: logs protegidos, IPs anonimizadas y soporte de traducciones.

= 1.0.1 =
Esta versión añade soporte para API Token de Cloudflare (más seguro que la Global API Key) y mejora el control manual del bypass con confirmaciones de seguridad.

== Server Requirements ==

- WordPress 6.9 o superior
- PHP 7.4 o superior
- Extensiones PHP: curl, json
- Permisos: capacidad de hacer peticiones HTTP salientes
- Cron: sistema de cron de WordPress funcional

== Support ==

- Autor: David Carrero Fernandez-Baillo
- Sitio web: https://carrero.es
- Contacto: https://carrero.es/contacto/

Si necesitas ayuda, envía un mensaje directo en X o usa el formulario de contacto. Issues y mejoras también son bienvenidas en el repositorio: https://github.com/dcarrero/cf-football-bypass

Este plugin nació de la necesidad real de proteger sitios web legítimos de los bloqueos masivos que afectan a la industria digital española durante los eventos deportivos.

== Specific Use Cases ==

Sitios de alto tráfico
- Permite seleccionar solo los registros críticos (www, dominio raíz)
- Mantiene otros servicios (mail, ftp, etc.) siempre proxied
- Minimiza el impacto en CDN y caché

Sitios con múltiples subdominios
- Control granular por subdominio
- Estrategias diferentes para servicios diferentes
- Flexibilidad total de configuración

Emergencias y override manual
- Botones de control manual para situaciones especiales
- No depende únicamente de la detección automática
- Permite reaccionar rápidamente ante fallos

== License ==

GPLv2 o posterior. Eres libre de usar, modificar y distribuir este plugin bajo los términos de la GPL.
