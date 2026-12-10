// Shared by extension.js (panel toggle) and prefs.js (settings window).
import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

const SERVICE_NAME = 'fiwu.service';

// Runs `fiwu --control <op>` (cli.py), which talks to the daemon; done(null) or done(reason).
export function fiwuControl(op, config, done) {
    try {
        const proc = Gio.Subprocess.new([GLib.find_program_in_path('fiwu') ?? '/usr/bin/fiwu', '--control', op],
            Gio.SubprocessFlags.STDIN_PIPE | Gio.SubprocessFlags.STDERR_PIPE);
        proc.communicate_utf8_async(config ? JSON.stringify(config) : null, null, (p, res) => {
            try {
                const [, , stderr] = p.communicate_utf8_finish(res);
                done(p.get_successful() ? null : (stderr.trim() || `exit ${p.get_exit_status()}`));
            } catch (e) {
                done(e.message);
            }
        });
    } catch (e) {
        done(e.message);
    }
}

// Calls onChange(active) now and on every ActiveState change; returns { isActive(), stop() }.
export function watchService(onChange) {
    let proxy = null;
    let sigId = null;

    // systemd exposes each unit through a dynamically resolved object path.
    Gio.DBus.system.call(
        'org.freedesktop.systemd1',
        '/org/freedesktop/systemd1',
        'org.freedesktop.systemd1.Manager',
        'LoadUnit',
        new GLib.Variant('(s)', [SERVICE_NAME]),
        new GLib.VariantType('(o)'),
        Gio.DBusCallFlags.NONE,
        -1,
        null,
        (conn, result) => {
            try {
                const [path] = conn.call_finish(result).deepUnpack();
                proxy = Gio.DBusProxy.new_sync(
                    Gio.DBus.system, Gio.DBusProxyFlags.NONE, null,
                    'org.freedesktop.systemd1',
                    path,
                    'org.freedesktop.systemd1.Unit',
                    null
                );
                onChange(proxy.get_cached_property('ActiveState')?.unpack() === 'active');
                sigId = proxy.connect('g-properties-changed', (_proxy, changed) => {
                    const v = changed.lookup_value('ActiveState', new GLib.VariantType('s'));
                    if (v) onChange(v.unpack() === 'active');
                });
            } catch (e) {
                console.error(`DBus watch error: ${e.message}`);
            }
        }
    );

    return {
        isActive: () => proxy?.get_cached_property('ActiveState')?.unpack() === 'active',
        stop: () => {
            if (sigId !== null) proxy.disconnect(sigId);  // connect() ids pair with disconnect(), not disconnectSignal()
            proxy = null;
            sigId = null;
        },
    };
}

// sudo start + enable (sudoers allows exactly these two); onFailed() if one cannot run.
export function startService(onFailed) {
    for (const action of ['start', 'enable']) {
        try {
            const proc = Gio.Subprocess.new(['sudo', '/usr/bin/systemctl', action, SERVICE_NAME], Gio.SubprocessFlags.NONE);
            proc.wait_async(null, (p, result) => {
                try {
                    p.wait_finish(result);
                } catch (e) {
                    console.error(`Failed to execute systemctl: ${e.message}`);
                    onFailed?.();
                }
            });
        } catch (e) {
            console.error(`Failed to spawn subprocess: ${e.message}`);
        }
    }
}
