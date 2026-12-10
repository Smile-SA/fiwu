import { Extension } from 'resource:///org/gnome/shell/extensions/extension.js';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as QuickSettings from 'resource:///org/gnome/shell/ui/quickSettings.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import Gio from 'gi://Gio';
import GObject from 'gi://GObject';
import { fiwuControl, watchService, startService } from './service.js';

const ServiceToggle = GObject.registerClass(
class ServiceToggle extends QuickSettings.QuickMenuToggle {
    _init(extensionPath, extension) {
        const iconFile = Gio.File.new_for_path(`${extensionPath}/logo-symbolic.svg`);
        const customGIcon = new Gio.FileIcon({ file: iconFile });
        super._init({
            title: 'Fiwu',
            gicon: customGIcon,
            toggleMode: true,
        });

        this.menu.setHeader(customGIcon, 'Fiwu');
        this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        const settingsItem = new PopupMenu.PopupMenuItem('Fiwu Settings');
        settingsItem.connect('activate', () => extension.openPreferences());
        this.menu.addMenuItem(settingsItem);

        this.checked = false;
        // Read the initial state, then keep the toggle synchronized
        // with service changes made outside this extension.
        this._service = watchService((active) => { this.checked = active; });
        this.connect('clicked', () => this._toggleService());
    }

    _toggleService() {
        // Starting or stopping the service is paired with enabling or disabling
        // it so the current choice also controls the next boot.
        // Stop goes through the daemon (fiwu --control); start stays on sudo, nothing listens while stopped
        if (!this.checked) {
            fiwuControl('stop', null, (error) => {
                if (!error) return;
                console.error(`Not stopped: ${error}`);
                Main.notify('Fiwu not stopped', error);
                this.checked = this._service.isActive();  // back to what systemd reports
            });
            return;
        }

        startService(() => { this.checked = !this.checked; });
    }

    destroy() {
        // The signal belongs to the unit proxy and must be disconnected before
        // the toggle is removed from the Quick Settings menu.
        this._service.stop();
        super.destroy();
    }
});

export default class ServiceToggleExtension extends Extension {
    enable() {
        this._toggle = new ServiceToggle(this.path, this);
        Main.panel.statusArea.quickSettings.menu.addItem(this._toggle);
    }

    disable() {
        if (this._toggle) {
            this._toggle.destroy();
            this._toggle = null;
        }
    }
}