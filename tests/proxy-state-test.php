<?php
/**
 * Pruebas del cambio de proxy contra un Cloudflare simulado. Sin dependencias:
 *
 *   php tests/proxy-state-test.php
 *
 * @package ES_Football_Bypass
 */

// phpcs:ignoreFile -- Fichero de pruebas: define dobles de funciones de WordPress y no se distribuye.

error_reporting( E_ALL );
set_error_handler( function ( $n, $m, $f, $l ) { throw new ErrorException( $m, 0, $n, $f, $l ); } );
define( 'ABSPATH', __DIR__ . '/' );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'DAY_IN_SECONDS', 86400 );
define( 'FS_CHMOD_FILE', 0644 );

class WP_Error {
	private $m;
	function __construct( $m ) { $this->m = $m; }
	function get_error_message() { return $this->m; }
}
class CF {
	static $total_skew = 0;
	static $zone, $reads, $writes, $read_fail, $write_fail, $ignore_writes, $per_page, $fail_page, $mails, $mail_ok, $opts = array(), $tr = array();
}
function is_wp_error( $x ) { return $x instanceof WP_Error; }
function get_option( $k, $d = false ) { return CF::$opts[ $k ] ?? ( 'admin_email' === $k ? 'a@example.com' : $d ); }
function update_option( $k, $v ) { CF::$opts[ $k ] = $v; return true; }
function get_transient( $k ) { return CF::$tr[ $k ] ?? false; }
function set_transient( $k, $v ) { CF::$tr[ $k ] = $v; return true; }
function apply_filters( $h, $v ) { return 'cfbcolorvivo_retry_delay_seconds' === $h || 'cfbcolorvivo_email_throttle_seconds' === $h ? 0 : $v; }
function __( $s ) { return $s; }
function wp_json_encode( $x, $f = 0 ) { return json_encode( $x, $f ); }
function current_time() { return gmdate( 'Y-m-d H:i:s' ); }
function wp_date( $f, $ts ) { return ( new DateTime( '@' . $ts ) )->setTimezone( new DateTimeZone( 'Europe/Madrid' ) )->format( $f ); }
function wp_mail( $t, $s, $b ) { CF::$mails[] = $s; return CF::$mail_ok; }
function is_email( $e ) { return false !== strpos( (string) $e, '@' ); }
function get_bloginfo() { return 'Sitio'; }
function home_url( $p = '' ) { return 'https://example.com' . $p; }
function admin_url( $p = '' ) { return $p; }
function sanitize_text_field( $s ) { return trim( $s ); }
function wp_generate_password( $n = 12 ) { return str_repeat( 'x', $n ); }
function wp_mkdir_p( $d ) { return is_dir( $d ) || mkdir( $d, 0777, true ); }
function wp_is_writable( $d ) { return is_writable( $d ); }
function wp_list_filter( $l, $a ) { return array_filter( $l, function ( $i ) use ( $a ) { return array_intersect_assoc( $a, $i ) === $a; } ); }
function wp_remote_retrieve_response_code( $r ) { return $r['c']; }
function wp_remote_retrieve_body( $r ) { return $r['b']; }
function wp_remote_retrieve_header() { return ''; }
function wp_remote_get( $u, $a ) {
	check( 0 === $a['redirection'], 'las lecturas no siguen redirecciones' );
	++CF::$reads;
	parse_str( parse_url( $u, PHP_URL_QUERY ), $q );
	if ( CF::$read_fail > 0 || (int) $q['page'] === CF::$fail_page ) {
		--CF::$read_fail;
		return new WP_Error( 'timeout' );
	}
	return array( 'c' => 200, 'b' => json_encode( array(
		'success'     => true,
		'result'      => array_slice( CF::$zone, ( $q['page'] - 1 ) * CF::$per_page, CF::$per_page ),
		'result_info' => array( 'total_count' => count( CF::$zone ) + CF::$total_skew, 'per_page' => CF::$per_page, 'page' => (int) $q['page'] ),
	) ) );
}
function wp_remote_request( $u, $a ) {
	++CF::$writes;
	check( 0 === $a['redirection'], 'los cambios no siguen redirecciones' );
	$p  = json_decode( $a['body'], true );
	$id = basename( $u );
	check( 'PATCH' === $a['method'] && ! array_diff( array_keys( $p ), array( 'proxied', 'ttl' ) ), 'solo se envía el campo proxied (y ttl)' );
	if ( CF::$write_fail > 0 ) {
		--CF::$write_fail;
		return array( 'c' => 403, 'b' => '{"success":false,"errors":[{"message":"Authentication error"}]}' );
	}
	foreach ( CF::$zone as $i => $z ) {
		if ( $z['id'] === $id ) {
			if ( ! CF::$ignore_writes ) {
				CF::$zone[ $i ]['proxied'] = $p['proxied'];
			}
			return array( 'c' => 200, 'b' => json_encode( array( 'success' => true, 'result' => CF::$zone[ $i ] ) ) );
		}
	}
	return array( 'c' => 404, 'b' => '{"success":false,"errors":[{"message":"Record not found"}]}' );
}

function wp_cache_delete() {}
function get_gmt_from_date( $d ) { return $d; }
/** Doble de $wpdb: solo entiende las consultas del bloqueo. */
class LockDB {
	public $options = 'wp_options';
	public $row     = null;
	function prepare( $q, ...$a ) { return array( $q, $a ); }
	function get_var( $q ) { return $this->row; }
	function query( $q ) {
		list( $sql, $a ) = $q;
		if ( 0 === strpos( $sql, 'INSERT' ) ) {
			if ( null !== $this->row ) { return 0; }
			$this->row = $a[1];
		} elseif ( 0 === strpos( $sql, 'UPDATE' ) ) {
			if ( $this->row !== $a[2] ) { return 0; }
			$this->row = $a[0];
		} else {
			if ( $this->row !== $a[1] ) { return 0; }
			$this->row = null;
		}
		return 1;
	}
}
$GLOBALS['wpdb'] = new LockDB();

$fails = 0;
$total = 0;
function check( $ok, $what ) {
	global $fails, $total;
	++$total;
	if ( ! $ok ) {
		++$fails;
		echo "FALLO: $what\n";
	}
}

// La clase es final: se carga una copia sin esa palabra para poder fijar el estado del feed.
$src = file_get_contents( __DIR__ . '/../includes/class-cfbcolorvivo-cloudflare-football-bypass.php' );
eval( '?>' . preg_replace( '/^final class/m', 'class', $src, 1 ) );

class Bypass extends Cfbcolorvivo_Cloudflare_Football_Bypass {
	public $blocks = false;
	function __construct() {}
	function compute_statuses_from_json( $f = false ) {
		return array( 'general' => $this->blocks ? 'SÍ' : 'NO', 'domain' => 'NO', 'blocked_domain_ips' => array(), 'last_update' => '' );
	}
	static function call( $o, $m, ...$a ) {
		$r = new ReflectionMethod( 'Cfbcolorvivo_Cloudflare_Football_Bypass', $m );
		if ( PHP_VERSION_ID < 80100 ) { $r->setAccessible( true ); }
		return $r->invokeArgs( $o, $a );
	}
	static function apply( $o, $proxied, &$log ) {
		$r = new ReflectionMethod( 'Cfbcolorvivo_Cloudflare_Football_Bypass', 'apply_proxy_to_records' );
		if ( PHP_VERSION_ID < 80100 ) { $r->setAccessible( true ); }
		return $r->invokeArgs( $o, array( $proxied, &$log ) );
	}
	static function set( $o, $p, $v ) {
		$r = new ReflectionProperty( 'Cfbcolorvivo_Cloudflare_Football_Bypass', $p );
		if ( PHP_VERSION_ID < 80100 ) { $r->setAccessible( true ); }
		$r->setValue( $o, $v );
	}
}
$GLOBALS['wp_filesystem'] = new class() {
	function exists( $p ) { return file_exists( $p ); }
	function get_contents( $p ) { return file_get_contents( $p ); }
	function put_contents( $p, $c ) { return file_put_contents( $p, $c ); }
	function is_writable( $p ) { return is_writable( $p ); }
};

function rec( $id, $name, $proxied = true, $content = '192.0.2.1', $type = 'A', $extra = array() ) {
	return $extra + compact( 'id', 'name', 'proxied', 'content', 'type' ) + array( 'ttl' => 1 );
}
/** Instalación limpia con la zona y la selección dadas; la primera comprobación ya se ha ejecutado sin bloqueos. */
function site( $zone, $selected, $first_run = true, $opts = array() ) {
	CF::$zone       = $zone;
	CF::$reads      = CF::$writes = CF::$read_fail = CF::$write_fail = CF::$fail_page = 0;
	CF::$per_page   = 100;
	CF::$ignore_writes = false;
	CF::$mail_ok    = true;
	CF::$mails      = CF::$tr = array();
	CF::$opts       = array( 'cfbcolorvivo_settings' => $opts + array(
		'cloudflare_api_key' => 'k', 'cloudflare_zone_id' => 'z', 'auth_type' => 'token', 'selected_records' => $selected,
		'force_proxy_off_override' => 1, 'email_notifications' => 1, 'logging_enabled' => 1, 'bypass_check_cooldown' => 5,
	) );
	$dir = sys_get_temp_dir() . '/esfb-test-' . getmypid();
	foreach ( glob( "$dir/*.log" ) ?: array() as $f ) { unlink( $f ); }
	$b = new Bypass();
	Bypass::set( $b, 'log_dir_path', $dir );
	if ( $first_run ) { run( $b, false ); CF::$writes = 0; CF::$mails = array(); }
	return $b;
}
function opt() { return CF::$opts['cfbcolorvivo_settings']; }
function run( $b, $blocks ) {
	$b->blocks = $blocks;
	// El cooldown se da por cumplido.
	CF::$opts['cfbcolorvivo_settings']['bypass_last_change'] = 1;
	Bypass::set( $b, 'settings_cache', null );
	$b->check_football_and_manage_cloudflare();
	return Bypass::call( $b, 'read_log_entries', 0 );
}
function last_check_log( $entries ) {
	$c = array_values( array_filter( $entries, function ( $e ) { return 'cron' === $e['type']; } ) );
	// Mismo segundo: el orden de lectura es el de escritura, así que la última es la buena.
	return end( $c )['context'];
}
function proxied( $id ) { return array_column( CF::$zone, 'proxied', 'id' )[ $id ]; }
const OFF_MAIL = '[Sitio] Cloudflare proxy disabled due to football blocks';
const ON_MAIL  = '[Sitio] Cloudflare proxy re-enabled';
const BAD_MAIL = '[Sitio] Cloudflare proxy change NOT confirmed';

// 1. Ciclo normal: OFF, sin repetir correos, y ON con el estado confirmado en el historial.
$b = site( array( rec( 'a', 'example.com' ), rec( 'w', 'www.example.com', true, 'example.com', 'CNAME' ) ), array( 'a', 'w' ) );
$c = last_check_log( run( $b, true ) );
check( ! proxied( 'a' ) && ! proxied( 'w' ) && 1 === opt()['bypass_active'], 'normal: proxy OFF y bypass activo' );
check( array( OFF_MAIL ) === CF::$mails, 'normal: un correo de OFF' );
check( 2 === $c['actualizados'] && 'OFF' === $c['detalle'][0]['estado_confirmado'] && 'ON' === $c['detalle'][0]['estado_anterior'], 'normal: historial OFF' );
run( $b, true );
check( 2 === CF::$writes && 1 === count( CF::$mails ), 'normal: la segunda pasada no escribe ni avisa' );
$c = last_check_log( run( $b, false ) );
check( proxied( 'a' ) && 0 === opt()['bypass_active'] && array( OFF_MAIL, ON_MAIL ) === CF::$mails, 'normal: reactivado' );
check( 'ON' === $c['detalle'][0]['estado_solicitado'] && 'ON' === $c['detalle'][0]['estado_confirmado'], 'normal: el historial muestra ON al reactivar' );

// 2. Registro borrado y creado de nuevo: se recupera el id y se cambia el proxy.
$b          = site( array( rec( 'old', 'example.com' ), rec( 'o', 'otro.example.com' ) ), array( 'old' ) );
CF::$zone[0] = rec( 'new', 'Example.com', true, '192.0.2.9' );
$log        = run( $b, true );
check( array( 'new' ) === opt()['selected_records'] && ! proxied( 'new' ) && proxied( 'o' ), 'id nuevo: recuperado' );
check( in_array( 'recuperacion', array_column( $log, 'type' ), true ) && array( OFF_MAIL ) === CF::$mails, 'id nuevo: registrado y avisado' );
check( array( 'new' ) === Bypass::call( $b, 'filter_selection', array( 'old' ), opt() ), 'id nuevo: una página abierta con el id viejo no pierde la selección' );

// 3. Sin coincidencia segura no se adopta nada, y se alerta una sola vez.
$b          = site( array( rec( 'old', 'example.com' ) ), array( 'old' ) );
CF::$zone   = array( rec( 'n1', 'example.com', true, '192.0.2.8' ), rec( 'n2', 'example.com', true, '192.0.2.9' ) );
run( $b, true );
$c = last_check_log( run( $b, true ) );
check( array( 'old' ) === opt()['selected_records'] && proxied( 'n1' ) && proxied( 'n2' ) && 0 === CF::$writes, 'ambiguo: no se toca nada' );
check( array( BAD_MAIL ) === CF::$mails && 0 === opt()['bypass_active'], 'ambiguo: una alerta y ningún correo de éxito' );
check( 2 === $c['fallo_repetido'] && 'registro no encontrado' === $c['detalle'][0]['accion'], 'ambiguo: historial' );
check( array( 'old' ) === Bypass::call( $b, 'filter_selection', array( 'old' ), opt() ), 'ambiguo: el registro perdido sigue en la selección' );

$s = Bypass::call( $b, 'sync_selected_records', array( 'selected_records' => array() ) + opt(), opt()['dns_records_cache'] );
check( 0 === $s['proxy_status']['alert'] && array() === $s['proxy_status']['failed'], 'ambiguo: al desmarcarlo se retira el aviso' );

// 4. Varios con el mismo nombre: decide el contenido.
$b           = site( array( rec( 'x1', 'example.com', true, '192.0.2.1' ), rec( 'x2', 'example.com', true, '192.0.2.2' ) ), array( 'x1', 'x2' ) );
CF::$zone    = array( rec( 'y2', 'example.com', true, '192.0.2.2' ), rec( 'y1', 'example.com', true, '192.0.2.1' ) );
run( $b, true );
check( array( 'y1', 'y2' ) === opt()['selected_records'] && 1 === opt()['bypass_active'], 'mismo nombre: emparejados por contenido' );

// 5. Un registro conocido que el usuario dejó sin marcar no se adopta nunca.
$b        = site( array( rec( 's', 'example.com' ), rec( 'u', 'example.com', true, '192.0.2.2' ) ), array( 's' ) );
CF::$zone = array( CF::$zone[1] );
run( $b, true );
check( array( 's' ) === opt()['selected_records'] && proxied( 'u' ), 'sin marcar: respetado' );

// 6. Actualización desde 2.0.x con el id ya caducado y sin datos de identidad.
$b = site( array( rec( 'new', 'example.com' ) ), array( 'old' ), false );
run( $b, true );
check( array( BAD_MAIL ) === CF::$mails && 0 === opt()['bypass_active'], '2.0.x caducado: alerta, sin éxito falso' );
// ... y con el id caducado todavía en la caché antigua, sí se recupera.
$b = site( array( rec( 'new', 'example.com' ) ), array( 'old' ), false, array( 'dns_records_cache' => array( rec( 'old', 'example.com' ) ) ) );
run( $b, true );
check( array( 'new' ) === opt()['selected_records'] && ! proxied( 'new' ), '2.0.x con caché: recuperado' );

// 7. Un rechazo puntual se resuelve con el segundo intento.
$b              = site( array( rec( 'a', 'example.com' ) ), array( 'a' ) );
CF::$write_fail = 1;
$c              = last_check_log( run( $b, true ) );
check( 2 === CF::$writes && 2 === $c['detalle'][0]['intentos'] && array( OFF_MAIL ) === CF::$mails, 'reintento: segundo intento confirmado' );

// 8. Rechazo persistente: alerta única; al resolverse llega la confirmación.
$b              = site( array( rec( 'a', 'example.com' ) ), array( 'a' ) );
CF::$write_fail = 99;
$c              = last_check_log( run( $b, true ) );
run( $b, true );
check( array( BAD_MAIL ) === CF::$mails && 0 === opt()['bypass_active'] && 1 === opt()['proxy_status']['alert'], '403: alerta única, bypass no activo' );
check( 'error' === $c['detalle'][0]['accion'] && 'ON' === $c['detalle'][0]['estado_confirmado'] && 'OFF' === $c['detalle'][0]['estado_solicitado'], '403: historial' );
CF::$write_fail = 0;
run( $b, true );
check( array( BAD_MAIL, OFF_MAIL ) === CF::$mails && 1 === opt()['bypass_active'] && 0 === opt()['proxy_status']['alert'], '403: resuelto' );

// 9. Fallo parcial: bypass activo, alerta, y el éxito solo cuando se confirman todos.
$b              = site( array( rec( 'a', 'example.com' ), rec( 'w', 'www.example.com' ) ), array( 'w', 'a' ) );
CF::$write_fail = 0;
CF::$zone[1]['id'] = 'gone';
CF::$zone[1]['type'] = 'CNAME';
run( $b, true );
check( 1 === opt()['bypass_active'] && array( BAD_MAIL ) === CF::$mails, 'parcial: alerta sin éxito' );
CF::$zone[1] = rec( 'w', 'www.example.com' );
run( $b, true );
check( array( BAD_MAIL, OFF_MAIL ) === CF::$mails, 'parcial: éxito al completarse' );

// 10. Cloudflare responde bien pero no aplica el cambio.
$b                 = site( array( rec( 'a', 'example.com' ) ), array( 'a' ) );
CF::$ignore_writes = true;
run( $b, true );
check( array( BAD_MAIL ) === CF::$mails && 0 === opt()['bypass_active'], 'no aplicado: detectado al releer' );

// 11. La reactivación que falla mantiene el bypass y se reintenta.
$b = site( array( rec( 'a', 'example.com' ) ), array( 'a' ) );
run( $b, true );
CF::$write_fail = 99;
run( $b, false );
check( 1 === opt()['bypass_active'] && array( OFF_MAIL, BAD_MAIL ) === CF::$mails, 'reactivación fallida: sigue activo' );
CF::$write_fail = 0;
run( $b, false );
check( 0 === opt()['bypass_active'] && proxied( 'a' ) && ON_MAIL === end( CF::$mails ), 'reactivación: resuelta después' );

// 12. Lecturas fallidas: la caché se conserva y un corte pasajero no alerta.
$b             = site( array( rec( 'a', 'example.com' ) ), array( 'a' ) );
CF::$read_fail = 1;
run( $b, true );
check( array( OFF_MAIL ) === CF::$mails, 'lectura: el segundo intento basta' );
CF::$read_fail = 4;
run( $b, true );
run( $b, true );
check( 1 === count( opt()['dns_records_cache'] ) && 1 === count( CF::$mails ), 'lectura: caché intacta y sin alerta' );
CF::$read_fail = 2;
run( $b, true );
check( BAD_MAIL === end( CF::$mails ), 'lectura: alerta a la tercera' );
CF::$read_fail = 0;
$b             = site( array( rec( 'a', 'example.com' ) ), array( 'a' ) );
CF::$read_fail = 99;
run( $b, true );
check( array( BAD_MAIL ) === CF::$mails && 0 === CF::$writes, 'lectura: con un cambio pendiente alerta ya' );

// 13. Lectura parcial: no se interpreta como registros borrados.
$b             = site( array( rec( 'a', 'example.com' ), rec( 'w', 'www.example.com' ) ), array( 'a', 'w' ) );
CF::$per_page  = 1;
CF::$fail_page = 2;
run( $b, false );
check( 2 === count( opt()['dns_records_cache'] ) && array( 'a', 'w' ) === opt()['selected_records'], 'lectura parcial: ignorada' );
CF::$fail_page = 0;
run( $b, true );
check( ! proxied( 'w' ), 'paginación: se leen todas las páginas' );

// 14. Sin selección, y registros que no admiten proxy.
$b = site( array( rec( 'a', 'example.com' ) ), array() );
run( $b, true );
check( 0 === opt()['bypass_active'] && array() === CF::$mails && proxied( 'a' ), 'sin selección: ni bypass ni correo' );
$b = site( array( rec( 'a', 'example.com' ), rec( 'p', 'lan.example.com', false, '10.0.0.1', 'A', array( 'proxiable' => false ) ) ), array( 'a', 'p' ) );
run( $b, true );
run( $b, false );
check( array( OFF_MAIL, ON_MAIL ) === CF::$mails && 2 === CF::$writes, 'no proxiable: no bloquea ni alerta' );

// 15. Un correo de alerta que no sale se reintenta.
$b              = site( array( rec( 'a', 'example.com' ) ), array( 'a' ) );
CF::$write_fail = 99;
CF::$mail_ok    = false;
run( $b, true );
CF::$mail_ok = true;
run( $b, true );
run( $b, true );
check( 2 === count( CF::$mails ), 'alerta: se reintenta hasta que sale' );

// 16. Historial filtrado y fecha del feed.
$b = site( array( rec( 'a', 'example.com' ) ), array( 'a' ) );
run( $b, true );
run( $b, true );
run( $b, false );
check( 2 === count( Bypass::call( $b, 'read_log_entries', 0, true ) ) && 4 === count( Bypass::call( $b, 'read_log_entries', 0 ) ), 'historial: solo cambios' );
check( Bypass::call( $b, 'is_change_entry', array( 'type' => 'cron', 'message' => '', 'context' => array( 'cambios' => 'Se aplicaron 1 cambios de proxy.' ) ) ), 'historial: entradas de la 2.0.x' );
check( '2026-12-21 09:51:38 CET' === Bypass::call( $b, 'format_feed_time', '2026-12-21 08:51:38Z' ), 'fecha del feed en hora local' );
check( '—' === Bypass::call( $b, 'format_feed_time', '' ) && 'zzz' === Bypass::call( $b, 'format_feed_time', 'zzz' ), 'fecha del feed vacía o rara' );

// 17. Bloqueo entre operaciones simultáneas.
global $wpdb;
$b         = site( array( rec( 'a', 'example.com' ) ), array( 'a' ) );
check( null === $wpdb->row, 'bloqueo: liberado al terminar' );
$wpdb->row = time() . '|otra';
$b->blocks = true;
check( false === $b->check_football_and_manage_cloudflare() && proxied( 'a' ) && null !== $wpdb->row, 'bloqueo: la segunda comprobación no hace nada' );
$log = array();
check( null === Bypass::apply( $b, false, $log ) && proxied( 'a' ), 'bloqueo: tampoco el cambio manual' );
$wpdb->row = ( time() - 601 ) . '|abandonado';
check( true === $b->check_football_and_manage_cloudflare() && ! proxied( 'a' ) && null === $wpdb->row, 'bloqueo: uno abandonado caduca' );

// 18. Recordatorio cada seis horas.
$b              = site( array( rec( 'a', 'example.com' ) ), array( 'a' ) );
CF::$write_fail = 999;
run( $b, true );
CF::$opts['cfbcolorvivo_settings']['proxy_status']['notified'] -= 5 * 3600;
run( $b, true );
check( 1 === count( CF::$mails ), 'recordatorio: antes de seis horas no se repite' );
CF::$opts['cfbcolorvivo_settings']['proxy_status']['notified'] -= 3600;
run( $b, true );
run( $b, true );
check( 2 === count( CF::$mails ), 'recordatorio: se repite una vez a las seis horas' );

// 19. El total que anuncia Cloudflare no cuadra con lo leído.
$b              = site( array( rec( 'a', 'example.com' ), rec( 'w', 'www.example.com' ) ), array( 'a', 'w' ) );
CF::$zone       = array( CF::$zone[0] );
CF::$total_skew = 1;
run( $b, false );
CF::$total_skew = 0;
check( 2 === count( opt()['dns_records_cache'] ), 'total distinto: lectura descartada' );

// 20. Comprobaciones con retraso.
$b = site( array( rec( 'a', 'example.com' ) ), array( 'a' ) );
check( 0 === Bypass::call( $b, 'check_delay' ), 'retraso: al día' );
CF::$opts['cfbcolorvivo_settings']['last_check'] = gmdate( 'Y-m-d H:i:s', time() - 7200 );
Bypass::set( $b, 'settings_cache', null );
check( Bypass::call( $b, 'check_delay' ) >= 7200, 'retraso: dos horas' );

echo $fails ? "$fails de $total comprobaciones han fallado\n" : "OK: $total comprobaciones\n";
exit( $fails ? 1 : 0 );
