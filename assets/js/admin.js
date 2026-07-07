/**
 * SVG Shield Admin JavaScript
 *
 * Lightweight vanilla JS (no React, no framework).
 * Progressive enhancement — page works without JS.
 *
 * Handles:
 * - Bulk security scan UI (start, progress, cancel, results)
 * - Quarantine page actions (restore, delete)
 * - Dismissible admin notices
 *
 * @since 1.0.0
 * @package SVGShield
 */

/* global svgShieldData, jQuery */

( function ( $ ) {
	'use strict';

	/**
	 * SVGShield admin module.
	 *
	 * Organized into three subsystems: Scanner, Quarantine, Notices.
	 * Each subsystem is self-contained and only activates on relevant pages.
	 */
	var SVGShield = {

		/**
		 * Initialize all admin UI subsystems.
		 *
		 * Called on DOM ready. Each subsystem checks for its required
		 * DOM elements before activating.
		 */
		init: function () {
			this.Scanner.init();
			this.Quarantine.init();
			this.Notices.init();
		},

		// =========================================================
		// Bulk Scanner Subsystem
		// =========================================================

		Scanner: {

			/** @type {boolean} */
			running: false,

			/** @type {number|null} */
			pollInterval: null,

			/** @type {Array<Object>} */
			results: [],

			/** @type {number} */
			totalFiles: 0,

			/**
			 * Initialize scanner page controls.
			 *
			 * @return {void}
			 */
			init: function () {
				var startBtn  = document.getElementById( 'svg-shield-start-scan' );
				var cancelBtn = document.getElementById( 'svg-shield-cancel-scan' );

				if ( ! startBtn && ! cancelBtn ) {
					return; // Not on scanner page.
				}

				if ( startBtn ) {
					this.totalFiles = parseInt( startBtn.getAttribute( 'data-svg-count' ) || '0', 10 );
					startBtn.addEventListener( 'click', this.start.bind( this ) );
				}

				if ( cancelBtn ) {
					cancelBtn.addEventListener( 'click', this.cancel.bind( this ) );
				}

				// Resume polling if scan was running on page load.
				var progressEl = document.querySelector( '.svg-shield-progress-container' );
				if ( progressEl && ! progressEl.hidden ) {
					this.running = true;
					this.pollProgress();
				}
			},

			/**
			 * Start a new bulk scan via AJAX.
			 *
			 * @return {void}
			 */
			start: function () {
				if ( this.running ) {
					return;
				}

				if ( this.totalFiles === 0 ) {
					SVGShield.showNotice( svgShieldData.strings.noFiles, 'warning' );
					return;
				}

				var dryRunEl        = document.getElementById( 'svg-shield-dry-run' );
				var autoRemediateEl = document.getElementById( 'svg-shield-auto-remediate' );
				var startBtn        = document.getElementById( 'svg-shield-start-scan' );
				var optionsEl       = document.querySelector( '.svg-shield-scan-options' );
				var statusEl        = document.getElementById( 'svg-shield-scan-results' );

				var dryRun       = dryRunEl ? dryRunEl.checked : false;
				var autoRemediate = autoRemediateEl ? autoRemediateEl.checked : true;

				// Update UI to running state.
				this.running = true;
				this.results = [];

				if ( startBtn ) {
					startBtn.disabled = true;
					startBtn.innerHTML =
						'<span class="svg-shield-spinner" aria-hidden="true"></span>' +
						SVGShield.escapeHtml( svgShieldData.strings.scanning );
				}

				if ( optionsEl ) {
					optionsEl.hidden = true;
				}

				if ( statusEl ) {
					statusEl.hidden = false;
					statusEl.innerHTML =
						'<div class="svg-shield-scan-status svg-shield-scan-status--running">' +
						'<span class="svg-shield-spinner" aria-hidden="true"></span>' +
						SVGShield.escapeHtml( svgShieldData.strings.scanning ) +
						'</div>';
				}

				this.updateProgress( 0, this.totalFiles, 0, 0, 0 );

				$.ajax( {
					url:    svgShieldData.ajaxUrl,
					method: 'POST',
					data: {
						action:         'svg_shield_bulk_scan',
						nonce:          svgShieldData.nonce,
						scan_action:    'start',
						dry_run:        dryRun ? '1' : '0',
						auto_remediate: autoRemediate ? '1' : '0',
					},
					success: ( function ( self ) {
						return function ( response ) {
							if ( response && response.success ) {
								self.processChunk();
							} else {
								var msg = ( response && response.data && response.data.message )
									? response.data.message
									: svgShieldData.strings.scanError;
								self.onError( msg );
							}
						};
					} )( this ),
					error: ( function ( self ) {
						return function () {
							self.onError( svgShieldData.strings.scanError );
						};
					} )( this ),
				} );
			},

			/**
			 * Process a single scan chunk.
			 *
			 * Recursively calls itself until scan is complete.
			 *
			 * @return {void}
			 */
			processChunk: function () {
				if ( ! this.running ) {
					return;
				}

				$.ajax( {
					url:    svgShieldData.ajaxUrl,
					method: 'POST',
					data: {
						action:      'svg_shield_bulk_scan',
						nonce:       svgShieldData.nonce,
						scan_action: 'chunk',
					},
					success: ( function ( self ) {
						return function ( response ) {
							if ( ! response || ! response.success ) {
								var msg = ( response && response.data && response.data.message )
									? response.data.message
									: svgShieldData.strings.scanError;
								self.onError( msg );
								return;
							}

							var data = response.data || {};

							self.updateProgress(
								data.processed || 0,
								data.total     || 0,
								data.safe      || 0,
								data.suspicious || 0,
								data.dangerous || 0
							);

							if ( data.chunk_results && data.chunk_results.length ) {
								self.results = self.results.concat( data.chunk_results );
							}

							if ( data.complete ) {
								self.onComplete( data );
							} else {
								// Small delay prevents CPU saturation on shared hosting.
								setTimeout( function () {
									self.processChunk();
								}, 250 );
							}
						};
					} )( this ),
					error: ( function ( self ) {
						return function () {
							self.onError( svgShieldData.strings.scanError );
						};
					} )( this ),
				} );
			},

			/**
			 * Poll progress for a scan running in another tab/context.
			 *
			 * @return {void}
			 */
			pollProgress: function () {
				var self = this;

				this.pollInterval = setInterval( function () {
					$.ajax( {
						url:    svgShieldData.ajaxUrl,
						method: 'POST',
						data: {
							action:      'svg_shield_bulk_scan',
							nonce:       svgShieldData.nonce,
							scan_action: 'progress',
						},
						success: function ( response ) {
							if ( ! response || ! response.success ) {
								return;
							}
							var d = response.data || {};
							if ( d.total ) {
								self.updateProgress(
									d.processed || 0,
									d.total      || 0,
									d.safe       || 0,
									d.suspicious || 0,
									d.dangerous  || 0
								);
							}
							if ( ! d.running ) {
								self.onComplete( d );
							}
						},
					} );
				}, 2000 );
			},

			/**
			 * Cancel the running scan.
			 *
			 * @return {void}
			 */
			cancel: function () {
				var self = this;

				$.ajax( {
					url:    svgShieldData.ajaxUrl,
					method: 'POST',
					data: {
						action:      'svg_shield_bulk_scan',
						nonce:       svgShieldData.nonce,
						scan_action: 'cancel',
					},
					complete: function () {
						self.running = false;
						if ( self.pollInterval ) {
							clearInterval( self.pollInterval );
						}

						var statusEl = document.getElementById( 'svg-shield-scan-results' );
						if ( statusEl ) {
							statusEl.hidden  = false;
							statusEl.innerHTML =
								'<div class="svg-shield-scan-status svg-shield-scan-status--error">' +
								SVGShield.escapeHtml( svgShieldData.strings.scanCancelled ) +
								'</div>';
						}

						self.resetStartButton();
					},
				} );
			},

			/**
			 * Update the progress bar, text, and badge counts.
			 *
			 * @param {number} processed  Files scanned so far.
			 * @param {number} total      Total files to scan.
			 * @param {number} safe       Safe count.
			 * @param {number} suspicious Suspicious count.
			 * @param {number} dangerous  Dangerous count.
			 * @return {void}
			 */
			updateProgress: function ( processed, total, safe, suspicious, dangerous ) {
				var container = document.querySelector( '.svg-shield-progress-container' );
				if ( ! container ) {
					return;
				}

				container.hidden = false;
				container.removeAttribute( 'hidden' );

				var pct  = total > 0 ? Math.min( 100, Math.round( ( processed / total ) * 100 ) ) : 0;
				var fill = container.querySelector( '.svg-shield-progress-bar__fill' );
				var bar  = container.querySelector( '.svg-shield-progress-bar' );
				var text = container.querySelector( '.svg-shield-progress-text' );

				if ( fill ) {
					fill.style.width = pct + '%';
				}

				if ( bar ) {
					bar.setAttribute( 'aria-valuenow', String( processed ) );
					bar.setAttribute( 'aria-valuemax', String( total ) );
				}

				if ( text ) {
					text.textContent =
						svgShieldData.strings.scanning + ' \u2014 ' +
						processed + ' ' +
						svgShieldData.strings.of + ' ' +
						total + ' ' +
						svgShieldData.strings.files;
				}

				// Update scan count badges.
				var counts = container.querySelector( '.svg-shield-scan-counts' );
				if ( counts ) {
					var badges = counts.querySelectorAll( '.svg-shield-badge' );
					if ( badges[0] ) {
						badges[0].textContent = safe + ' ' + svgShieldData.strings.safe;
					}
					if ( badges[1] ) {
						badges[1].textContent = suspicious + ' ' + svgShieldData.strings.suspicious;
					}
					if ( badges[2] ) {
						badges[2].textContent = dangerous + ' ' + svgShieldData.strings.dangerous;
					}
				}
			},

			/**
			 * Handle scan completion.
			 *
			 * @param {Object} data Final scan data from server.
			 * @return {void}
			 */
			onComplete: function ( data ) {
				this.running = false;

				if ( this.pollInterval ) {
					clearInterval( this.pollInterval );
				}

				// Update progress to 100%.
				if ( data && data.total ) {
					this.updateProgress(
						data.total,
						data.total,
						data.safe       || 0,
						data.suspicious || 0,
						data.dangerous  || 0
					);
				}

				var statusEl = document.getElementById( 'svg-shield-scan-results' );
				if ( statusEl ) {
					statusEl.hidden = false;
					statusEl.innerHTML =
						'<div class="svg-shield-scan-status svg-shield-scan-status--complete">' +
						'&#10003; ' + SVGShield.escapeHtml( svgShieldData.strings.scanComplete ) +
						'</div>';
				}

				this.resetStartButton();

				// Render results table.
				var completeSection = document.getElementById( 'svg-shield-scan-complete-results' );
				var tbody = document.getElementById( 'svg-shield-scan-results-body' );

				if ( completeSection && tbody && this.results.length > 0 ) {
					completeSection.hidden = false;
					completeSection.removeAttribute( 'hidden' );
					tbody.innerHTML = this.renderRows( this.results );
				}
			},

			/**
			 * Handle scan error.
			 *
			 * @param {string} message Error message string.
			 * @return {void}
			 */
			onError: function ( message ) {
				this.running = false;

				if ( this.pollInterval ) {
					clearInterval( this.pollInterval );
				}

				var statusEl = document.getElementById( 'svg-shield-scan-results' );
				if ( statusEl ) {
					statusEl.hidden = false;
					statusEl.innerHTML =
						'<div class="svg-shield-scan-status svg-shield-scan-status--error">' +
						SVGShield.escapeHtml( message ) +
						'</div>';
				}

				this.resetStartButton();
				SVGShield.showNotice( message, 'error' );
			},

			/**
			 * Re-enable and reset the start scan button.
			 *
			 * @return {void}
			 */
			resetStartButton: function () {
				var startBtn = document.getElementById( 'svg-shield-start-scan' );
				if ( startBtn ) {
					startBtn.disabled    = false;
					startBtn.textContent = svgShieldData.strings.startScan;
				}
			},

			/**
			 * Render HTML table rows from scan result objects.
			 *
			 * All dynamic values are escaped to prevent XSS.
			 *
			 * @param {Array<Object>} results Array of scan result objects.
			 * @return {string} HTML string for tbody.
			 */
			renderRows: function ( results ) {
				var rows = '';

				for ( var i = 0; i < results.length; i++ ) {
					var r        = results[ i ];
					var level    = r.threat_level || 'safe';
					var action   = r.action       || '\u2014';
					var file     = r.file_name    || '(unknown)';
					var findings = String( r.findings || 0 );
					var label    = level.charAt( 0 ).toUpperCase() + level.slice( 1 );

					rows +=
						'<tr>' +
						'<td>' + SVGShield.escapeHtml( file ) + '</td>' +
						'<td><span class="svg-shield-badge svg-shield-badge--' +
							SVGShield.escapeHtml( level ) + '">' +
							SVGShield.escapeHtml( label ) +
						'</span></td>' +
						'<td>' + SVGShield.escapeHtml( findings ) + '</td>' +
						'<td>' + SVGShield.escapeHtml( action ) + '</td>' +
						'</tr>';
				}

				return rows;
			},
		},

		// =========================================================
		// Quarantine Subsystem
		// =========================================================

		Quarantine: {

			/**
			 * Initialize quarantine page event listeners.
			 *
			 * Uses event delegation on the page wrapper for performance.
			 *
			 * @return {void}
			 */
			init: function () {
				var wrap = document.querySelector( '.svg-shield-wrap' );
				if ( ! wrap ) {
					return;
				}

				// Check for any quarantine buttons before attaching listener.
				var hasButtons =
					wrap.querySelector( '.svg-shield-restore-btn' ) ||
					wrap.querySelector( '.svg-shield-delete-btn' );

				if ( ! hasButtons ) {
					return;
				}

				wrap.addEventListener( 'click', ( function ( self ) {
					return function ( e ) {
						var target = e.target;

						if ( target.classList.contains( 'svg-shield-restore-btn' ) ) {
							e.preventDefault();
							if ( window.confirm( svgShieldData.strings.confirmRestore ) ) {
								self.handle( target.getAttribute( 'data-quarantine-id' ), 'restore', target );
							}
						}

						if ( target.classList.contains( 'svg-shield-delete-btn' ) ) {
							e.preventDefault();
							if ( window.confirm( svgShieldData.strings.confirmDelete ) ) {
								self.handle( target.getAttribute( 'data-quarantine-id' ), 'delete', target );
							}
						}
					};
				} )( this ) );
			},

			/**
			 * Send a quarantine action request to the server.
			 *
			 * @param {string}  id     Quarantine record ID.
			 * @param {string}  action 'restore' or 'delete'.
			 * @param {Element} btn    The triggering button element.
			 * @return {void}
			 */
			handle: function ( id, action, btn ) {
				if ( ! id ) {
					return;
				}

				var row = document.getElementById( 'quarantine-row-' + id );

				// Lock button while request is in flight.
				btn.disabled    = true;
				btn.textContent = svgShieldData.strings.processing;

				$.ajax( {
					url:    svgShieldData.ajaxUrl,
					method: 'POST',
					data: {
						action:            'svg_shield_quarantine_file',
						nonce:             svgShieldData.nonce,
						quarantine_id:     id,
						quarantine_action: action,
					},
					success: function ( response ) {
						if ( response && response.success ) {
							var msg = action === 'restore'
								? svgShieldData.strings.fileRestored
								: svgShieldData.strings.fileDeleted;

							SVGShield.showNotice( msg, 'success' );

							if ( row ) {
								row.classList.add( 'svg-shield-row-removing' );
								setTimeout( function () {
									if ( row.parentNode ) {
										row.parentNode.removeChild( row );
									}
								}, 350 );
							}
						} else {
							var errMsg = ( response && response.data && response.data.message )
								? response.data.message
								: svgShieldData.strings.actionFailed;

							btn.disabled    = false;
							btn.textContent = action === 'restore'
								? svgShieldData.strings.restore
								: svgShieldData.strings.deletePermanently;

							SVGShield.showNotice( errMsg, 'error' );
						}
					},
					error: function () {
						btn.disabled    = false;
						btn.textContent = action === 'restore'
							? svgShieldData.strings.restore
							: svgShieldData.strings.deletePermanently;
						SVGShield.showNotice( svgShieldData.strings.actionFailed, 'error' );
					},
				} );
			},
		},

		// =========================================================
		// Admin Notices Subsystem
		// =========================================================

		Notices: {

			/**
			 * Attach handlers to SVG Shield dismissible notices.
			 *
			 * Records user dismissals via AJAX so they persist.
			 *
			 * @return {void}
			 */
			init: function () {
				var notices = document.querySelectorAll(
					'.svg-shield-upload-notice[data-notice-key]'
				);

				for ( var i = 0; i < notices.length; i++ ) {
					var notice    = notices[ i ];
					var dismissBtn = notice.querySelector( '.notice-dismiss' );

					if ( dismissBtn ) {
						( function ( key ) {
							dismissBtn.addEventListener( 'click', function () {
								$.post( svgShieldData.ajaxUrl, {
									action:     'svg_shield_dismiss_notice',
									nonce:      svgShieldData.nonce,
									notice_key: key,
								} );
							} );
						} )( notice.getAttribute( 'data-notice-key' ) );
					}
				}
			},
		},

		// =========================================================
		// Shared Utilities
		// =========================================================

		/**
		 * Inject a transient admin-style notice into the page.
		 *
		 * @param {string} message Text content (will be escaped).
		 * @param {string} type    'success' | 'warning' | 'error' | 'info'
		 * @return {void}
		 */
		showNotice: function ( message, type ) {
			type = type || 'info';

			var notice = document.createElement( 'div' );
			notice.className = 'notice notice-' + type + ' is-dismissible';
			notice.setAttribute( 'role', 'alert' );

			var p = document.createElement( 'p' );
			p.textContent = message; // textContent is XSS-safe.
			notice.appendChild( p );

			var dismissBtn = document.createElement( 'button' );
			dismissBtn.type      = 'button';
			dismissBtn.className = 'notice-dismiss';
			dismissBtn.innerHTML = '<span class="screen-reader-text">Dismiss</span>';
			dismissBtn.addEventListener( 'click', function () {
				if ( notice.parentNode ) {
					notice.parentNode.removeChild( notice );
				}
			} );
			notice.appendChild( dismissBtn );

			var wrap = document.querySelector( '.svg-shield-header' );
			if ( wrap && wrap.parentNode ) {
				wrap.parentNode.insertBefore( notice, wrap.nextSibling );
			} else {
				var pageWrap = document.querySelector( '.svg-shield-wrap' );
				if ( pageWrap ) {
					pageWrap.insertBefore( notice, pageWrap.firstChild );
				}
			}

			// Auto-dismiss success notices after 5 seconds.
			if ( type === 'success' ) {
				setTimeout( function () {
					if ( notice.parentNode ) {
						notice.style.opacity = '0';
						notice.style.transition = 'opacity 0.4s ease';
						setTimeout( function () {
							if ( notice.parentNode ) {
								notice.parentNode.removeChild( notice );
							}
						}, 420 );
					}
				}, 5000 );
			}
		},

		/**
		 * Escape HTML special characters to prevent XSS.
		 *
		 * Use for values inserted into innerHTML.
		 * Not needed for textContent assignments.
		 *
		 * @param {string} str Raw string input.
		 * @return {string}    HTML-escaped string.
		 */
		escapeHtml: function ( str ) {
			var map = {
				'&':  '&amp;',
				'<':  '&lt;',
				'>':  '&gt;',
				'"':  '&quot;',
				"'":  '&#039;',
			};
			return String( str ).replace( /[&<>"']/g, function ( ch ) {
				return map[ ch ];
			} );
		},
	};

	// Initialize on DOM ready.
	$( function () {
		SVGShield.init();
	} );

} )( jQuery );
