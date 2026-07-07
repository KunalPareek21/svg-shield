<?php
/**
 * LogRepository - database persistence for security log entries.
 *
 * @package SVGShield\Logging
 */

declare(strict_types=1);

namespace SVGShield\Logging;

/**
 * Handles reading and writing log entries to the custom database table.
 */
class LogRepository {

	/** @var string Database table name (without prefix). */
	private const TABLE = 'svg_shield_logs';

	/**
	 * Insert a log entry into the database.
	 *
	 * @param array<string, mixed> $data Log entry data.
	 * @return int|false Inserted row ID or false on failure.
	 */
	public function insert( array $data ): int|false {
		global $wpdb;

		$result = $wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
			$wpdb->prefix . self::TABLE,
			[
				'event_type' => sanitize_text_field( $data['event_type'] ?? 'info' ),
				'severity'   => sanitize_text_field( $data['severity'] ?? 'info' ),
				'file_path'  => $data['file_path'] ?? '',
				'file_hash'  => sanitize_text_field( $data['file_hash'] ?? '' ),
				'user_id'    => absint( $data['user_id'] ?? get_current_user_id() ),
				'message'    => sanitize_textarea_field( $data['message'] ?? '' ),
				'context'    => wp_json_encode( $data['context'] ?? [] ),
				'created_at' => current_time( 'mysql' ),
			],
			[ '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s' ]
		);

		if ( false === $result ) {
			return false;
		}

		return (int) $wpdb->insert_id;
	}

	/**
	 * Retrieve paginated log entries with optional filtering.
	 *
	 * @param array<string, mixed> $args Query arguments.
	 * @return array{entries: array<mixed>, total: int}
	 */
	public function get_entries( array $args = [] ): array {
		global $wpdb;

		$defaults = [
			'per_page'   => 25,
			'page'       => 1,
			'severity'   => '',
			'event_type' => '',
			'search'     => '',
			'orderby'    => 'created_at',
			'order'      => 'DESC',
		];

		$args    = wp_parse_args( $args, $defaults );
		$table   = $wpdb->prefix . self::TABLE;
		$where   = [ '1=1' ];
		$prepare = [];

		if ( ! empty( $args['severity'] ) ) {
			$where[]   = 'severity = %s';
			$prepare[] = $args['severity'];
		}

		if ( ! empty( $args['event_type'] ) ) {
			$where[]   = 'event_type = %s';
			$prepare[] = $args['event_type'];
		}

		if ( ! empty( $args['search'] ) ) {
			$where[]   = '(message LIKE %s OR file_path LIKE %s)';
			$prepare[] = '%' . $wpdb->esc_like( $args['search'] ) . '%';
			$prepare[] = '%' . $wpdb->esc_like( $args['search'] ) . '%';
		}

		$where_sql = implode( ' AND ', $where );
		$order_sql = sprintf(
			'%s %s',
			in_array( $args['orderby'], [ 'created_at', 'severity', 'event_type' ], true )
				? $args['orderby']
				: 'created_at',
			'ASC' === strtoupper( $args['order'] ) ? 'ASC' : 'DESC'
		);

		$offset  = ( max( 1, (int) $args['page'] ) - 1 ) * (int) $args['per_page'];
		$limit   = (int) $args['per_page'];

		// Build the queries safely.
		if ( ! empty( $prepare ) ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
			$total = (int) $wpdb->get_var(
				$wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE {$where_sql}", $prepare ) // phpcs:ignore
			);
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
			$entries = $wpdb->get_results(
				$wpdb->prepare( "SELECT * FROM {$table} WHERE {$where_sql} ORDER BY {$order_sql} LIMIT %d OFFSET %d", array_merge( $prepare, [ $limit, $offset ] ) ), // phpcs:ignore
				ARRAY_A
			);
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$entries = $wpdb->get_results(
				$wpdb->prepare( "SELECT * FROM {$table} ORDER BY {$order_sql} LIMIT %d OFFSET %d", $limit, $offset ), // phpcs:ignore
				ARRAY_A
			);
		}

		return [
			'entries' => $entries ?: [],
			'total'   => $total,
		];
	}

	/**
	 * Delete log entries older than the specified number of days.
	 *
	 * @param int $days Retention period in days.
	 * @return int Number of rows deleted.
	 */
	public function delete_old_entries( int $days ): int {
		global $wpdb;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery
		$result = $wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->prefix}" . self::TABLE . " WHERE created_at < DATE_SUB(NOW(), INTERVAL %d DAY)", // phpcs:ignore
				$days
			)
		);

		return (int) $result;
	}

	/**
	 * Delete all log entries (used on settings clear action).
	 *
	 * TRUNCATE does not accept parameters so prepare() cannot be used.
	 * The table name is safe: it is composed solely of $wpdb->prefix (trusted)
	 * and a hardcoded class constant, never from user input.
	 *
	 * @return bool
	 */
	public function truncate(): bool {
		global $wpdb;

		$table = $wpdb->prefix . self::TABLE;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.SchemaChange
		return (bool) $wpdb->query( "TRUNCATE TABLE `{$table}`" );
	}

	/**
	 * Get summary statistics for the dashboard widget.
	 *
	 * The table name is composed of $wpdb->prefix (trusted) and a hardcoded
	 * class constant — never from user input. No user-supplied values are
	 * interpolated into the query.
	 *
	 * @return array<string, int>
	 */
	public function get_summary_stats(): array {
		global $wpdb;

		$table = $wpdb->prefix . self::TABLE;

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows = $wpdb->get_results(
			"SELECT severity, COUNT(*) AS count FROM `{$table}` GROUP BY severity",
			ARRAY_A
		);

		$stats = [
			'total'    => 0,
			'info'     => 0,
			'warning'  => 0,
			'critical' => 0,
			'error'    => 0,
		];

		foreach ( (array) $rows as $row ) {
			$severity = sanitize_key( $row['severity'] ?? 'info' );
			$count    = (int) ( $row['count'] ?? 0 );
			if ( array_key_exists( $severity, $stats ) ) {
				$stats[ $severity ] = $count;
			}
			$stats['total'] += $count;
		}

		return $stats;
	}
}
