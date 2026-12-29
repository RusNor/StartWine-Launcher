#!/usr/bin/env python3
"""
Copyright (c) 2020 Maslov N.G. Normatov R.R.

This file is part of StartWine-Launcher.
https://github.com/RusNor/StartWine-Launcher

StartWine-Launcher is free software: you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your option) any
later version.

StartWine-Launcher is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with
StartWine-Launcher. If not, see http://www.gnu.org/licenses/.
"""

# noinspection PyUnresolvedReferences
# pyright: reportAttributeAccessIssue=false

import os
from os import environ
import time
from sys import argv, exit
from pathlib import Path
import shutil
from warnings import filterwarnings
import json
from urllib.request import urlopen
from urllib.error import HTTPError, URLError

if not os.getenv('GSK_RENDERER') or os.getenv('GSK_RENDERER') == 'vulkan':
    environ['ENABLE_VKBASALT'] = '0'

import gi
gi.require_version('Gtk', '4.0')
gi.require_version('Gdk', '4.0')
from gi.repository import Gdk, Gio, GLib, Gtk
from sw_data import Msg as msg
from sw_data import TermColors as tc
from sw_data import (
    sw_gog_db, sw_epic_items, sw_steam_db, sw_epic_exe_data_json,
    sw_gog_exe_data_json, sw_exe_data_json
)
from sw_progress import SwProgressBar
from sw_func import get_steam_content

filterwarnings('ignore')

#############################___PATH_DATA___:

program_name = 'StartWine'
sw_home = Path.home()
sw_scripts = Path(__file__).absolute().parent
sw_path = sw_scripts.parent.parent
sw_default_path = sw_home.joinpath('.local', 'share', 'StartWine')
sw_fm_cache = sw_home.joinpath('.cache', 'sw_fm')
sw_menu_json = sw_fm_cache.joinpath('sw_menu.json')
sw_css = sw_path.joinpath('data', 'img', 'sw_themes', 'css')
sw_css_dark = sw_css.joinpath('dark', 'gtk.css')
sw_css_light = sw_css.joinpath('light', 'gtk.css')
sw_css_custom = sw_css.joinpath('custom', 'gtk.css')
sw_logo = sw_path.joinpath('data', 'img', 'gui_icons', 'sw_large_light.svg')
icon_folder = sw_path.joinpath(
    'data', 'img', 'gui_icons', 'hicolor', 'symbolic', 'apps', 'folder-symbolic.svg'
)

############################___SET_CSS_STYLE___:

gtk_css_provider = Gtk.CssProvider()

if sw_menu_json.exists():
    with open(sw_menu_json, 'r', encoding='utf-8') as f:
        dict_ini = json.load(f)
        f.close()

    if dict_ini['color_scheme'] == 'dark':
        gtk_css_provider.load_from_file(Gio.File.new_for_path(bytes(sw_css_dark)))
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(),
            gtk_css_provider,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )
    elif dict_ini['color_scheme'] == 'light':
        gtk_css_provider.load_from_file(Gio.File.new_for_path(bytes(sw_css_light)))
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(),
            gtk_css_provider,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )
    elif dict_ini['color_scheme'] == 'custom':
        gtk_css_provider.load_from_file(Gio.File.new_for_path(bytes(sw_css_custom)))
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(),
            gtk_css_provider,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )


class SwPathManager(Gtk.Application):
    """StartWine install path chooser."""

    def __init__(self, source_path):
        super().__init__(flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.source_path = Path(source_path)
        self.local_path = Path.home().joinpath('.local', 'share', 'StartWine')
        self.window = None
        self.label_btn_ok = None
        self.btn_ok = None
        self.headerbar = None
        self.entry_main = None
        self.label_main = None
        self.image = None
        self.paintable_icon = None
        self.image_folder = None
        self.btn_main = None
        self.box_entry = None
        self.grid_content = None
        #self.connect('activate', self.activate)

    def do_activate(self):

        self.window = Gtk.Window(
                                application=self,
                                css_name='sw_window',
                                default_height=320,
                                default_width=640,
        )
        self.window.remove_css_class('background')
        self.window.add_css_class('sw_background')
        self.window.set_resizable(False)

        self.label_btn_ok = Gtk.Label(css_name='sw_label', label=msg.msg_dict['ok'])
        self.btn_ok = Gtk.Button(css_name='sw_button_accept')
        self.btn_ok.set_valign(Gtk.Align.CENTER)
        self.btn_ok.set_child(self.label_btn_ok)
        self.btn_ok.set_size_request(120, 16)
        self.btn_ok.connect('clicked', self._accept_response)

        self.headerbar = Gtk.HeaderBar(
                        css_name='sw_header_top',
                        show_title_buttons=False,
        )
        self.headerbar.pack_end(self.btn_ok)
        self.headerbar.set_title_widget(Gtk.Label())

        self.entry_main = Gtk.Entry(
                                    css_name='sw_entry',
                                    margin_start=8,
                                    margin_end=8,
                                    hexpand=True,
                                    valign=Gtk.Align.CENTER,
                                    text=f'{self.source_path}',
        )
        self.label_main = Gtk.Label(css_name='sw_label', label=msg.msg_dict['select_sw_path'])

        self.image = Gtk.Picture(css_name='sw_picture')
        self.image.set_content_fit(Gtk.ContentFit.COVER)
        self.image.set_margin_start(64)
        self.image.set_margin_end(64)
        self.image.set_size_request(-1, 128)
        self.paintable_icon = Gtk.IconPaintable.new_for_file(
                                Gio.File.new_for_path(f'{sw_logo}'), 1024, 1
        )
        self.image.set_paintable(self.paintable_icon)

        self.image_folder = Gtk.Image(css_name='sw_image')
        self.image_folder.set_from_file(f"{icon_folder}")

        self.btn_main = Gtk.Button(css_name='sw_button')
        self.btn_main.set_halign(Gtk.Align.END)
        self.btn_main.set_child(self.image_folder)
        self.btn_main.set_tooltip_markup(msg.msg_dict['select_sw_path'])
        self.btn_main.connect('clicked', self._select_path)

        self.box_entry = Gtk.Box(css_name='sw_box', orientation=Gtk.Orientation.HORIZONTAL)
        self.box_entry.append(self.entry_main)
        self.box_entry.append(self.btn_main)

        self.grid_content = Gtk.Grid(css_name='sw_grid')
        self.grid_content.set_row_spacing(16)
        self.grid_content.set_column_spacing(32)
        self.grid_content.set_margin_top(32)
        self.grid_content.set_margin_bottom(32)
        self.grid_content.set_margin_start(32)
        self.grid_content.set_margin_end(32)
        self.grid_content.attach(self.image, 0, 1, 1, 1)
        self.grid_content.attach(self.label_main, 0, 2, 1, 1)
        self.grid_content.attach(self.box_entry, 0, 3, 1, 1)

        self.window.set_titlebar(self.headerbar)
        self.window.set_child(self.grid_content)
        self.window.present()
        self.entry_main.select_region(0,0)

    def _select_path(self, _):

        title = msg.msg_dict['change_directory']
        dialog = SwDialogDirectory(title=title)
        dialog.select_folder(
                    parent=self.window,
                    cancellable=Gio.Cancellable(),
                    callback=self._get_folder,
        )

    def _get_folder(self, dialog, res):

        try:
            result = dialog.select_folder_finish(res)
        except GLib.GError:
            pass
        else:
            if self.entry_main:
                self.entry_main.set_text(str(result.get_path()))

    def _accept_response(self, _):

        if self.entry_main:
            dest_path = Path(self.entry_main.get_text())

            if not str(dest_path).endswith('StartWine'):
                if dest_path.exists():
                    dest_path = dest_path.joinpath('StartWine')
                else:
                    if self.label_main:
                        self.label_main.add_css_class('warning')
                        self.label_main.set_label(msg.msg_dict['correct_path'])

                    print(f'path {dest_path} not exists')
                    return None

            if str(dest_path) == str(self.source_path):
                try_create_swrc(dest_path)
                print(f'run StartWine from {dest_path}')

            elif dest_path.exists():
                print('path exists, skip...')
                if dest_path != self.local_path and self.local_path.exists():
                    shutil.rmtree(self.local_path)

                try_create_swrc(dest_path)
                print(f'run StartWine from {dest_path}')

            elif str(dest_path).endswith('StartWine'):
                print(f'move StartWine to {dest_path}')
                if not dest_path.parent.exists():
                    dest_path.parent.mkdir(parents=True, exist_ok=True)
                try:
                    shutil.move(self.source_path, dest_path)
                except (OSError, IOError, PermissionError) as e:
                    print(e)
                else:
                    try_create_swrc(dest_path)

            if self.window:
                self.window.close()

        return None


def try_create_swrc(dest_path):
    """___write new program path to rc config___"""

    if not Path.home().joinpath('.config').exists():
        Path.home().joinpath('.config').mkdir(parents=True, exist_ok=True)

    swrc_path = Path.home().joinpath('.config', 'swrc')
    with open(swrc_path, 'w', encoding='utf-8') as rc:
        rc.write(f'{dest_path}')
        rc.close()


class SwCrier(Gtk.Application):
    """Application for providing a set of dialog windows."""
    def __init__(
            self,
            app=None,
            title="",
            text_message=[],
            message_type="",
            response=[msg.msg_dict['yes'], msg.msg_dict['no']],
            file=None,
            mime_types=None,
            *args,
            **kwargs
        ):
        super().__init__(flags=Gio.ApplicationFlags.FLAGS_NONE, *args, **kwargs)
        GLib.set_prgname(program_name)

        if app is None:
            self.app = self
        else:
            self.app = app

        self.title = title
        self.text_message = text_message
        self.message_type = message_type

        if len(self.text_message) > 1:
            self.title_text = self.text_message[0]
            self.desc_text = self.text_message[1]
        elif len(self.text_message) == 1:
            self.title_text = ""
            self.desc_text = self.text_message[0]
        else:
            self.title_text = ""
            self.desc_text = ""

        self.response = response
        if response == ["Ok", "Cancel"]:
            self.response = [msg.msg_dict['yes'], msg.msg_dict['no']]

        self.file = file
        self.mime_types = mime_types
        self.connect('activate', self.activate)

    def activate(self, _):
        """Activate application."""

        if self.message_type in ['INFO', 'ERROR', 'WARNING']:
            self.info()

        elif self.message_type == 'QUESTION':
            self.question()

        elif self.message_type == 'TEXT':
            self.text_editor()

        elif self.message_type == 'FILE':
            self.file_selector()

        else:
            on_helper()

    def info(self):
        """Building the info dialog window."""

        header = Gtk.HeaderBar(
                        css_name='sw_header_top',
                        show_title_buttons=False,
        )
        title_label = Gtk.Label(
                        css_name='sw_label_title',
                        wrap=True,
                        natural_wrap_mode=True,
                        label=self.title_text,
        )
        label = Gtk.Label(
                        css_name='sw_label',
                        wrap=True,
                        natural_wrap_mode=True,
                        label=self.desc_text,
        )
        btn_ok = Gtk.Button(
                        css_name='sw_button_accept',
                        label=msg.msg_dict['ok'],
                        valign=Gtk.Align.CENTER,
                        margin_start=4,
                        margin_end=4,
                        margin_bottom=4,
                        margin_top=4,
        )
        btn_ok.set_size_request(120, 16)
        box_content = Gtk.Box(
                        css_name='sw_message_box',
                        orientation=Gtk.Orientation.VERTICAL,
                        spacing=8,
                        margin_top=8,
                        margin_bottom=8,
                        margin_start=8,
                        margin_end=8,
        )
        dialog = Gtk.Window(
                        css_name='sw_window',
                        application=self.app,
                        titlebar=header,
                        title=f'{program_name} {self.message_type}',
                        child=box_content,
                        default_height=120,
                        default_width=540,
        )
        dialog.remove_css_class('background')
        dialog.add_css_class('sw_background')
        box_content.append(title_label)
        box_content.append(label)
        header.pack_end(btn_ok)
        btn_ok.connect('clicked', self.cb_btn, dialog)
        btn_ok.grab_focus()
        dialog.set_default_size(540, 120)
        dialog.set_size_request(540, 120)
        dialog.set_resizable(False)
        dialog.present()

    def question(self):
        """Building the question dialog window."""

        header = Gtk.HeaderBar(
                        css_name='sw_header_top',
                        show_title_buttons=False,
        )
        title_label = Gtk.Label(
                        css_name='sw_label_title',
                        wrap=True,
                        natural_wrap_mode=True,
                        label=self.title_text,
        )
        label = Gtk.Label(
                        css_name='sw_label_desc',
                        wrap=True,
                        natural_wrap_mode=True,
                        label=self.desc_text,
        )
        btn_yes = Gtk.Button(
                        css_name='sw_button_accept',
                        label=self.response[0],
                        valign=Gtk.Align.CENTER,
                        margin_start=4,
                        margin_end=4,
                        margin_bottom=4,
                        margin_top=4,
        )
        btn_yes.set_size_request(120, 16)

        btn_no = Gtk.Button(
                        css_name='sw_button_cancel',
                        label=self.response[1],
                        valign=Gtk.Align.CENTER,
                        margin_start=4,
                        margin_end=4,
                        margin_bottom=4,
                        margin_top=4,
        )
        btn_no.set_size_request(120, 16)

        box_content = Gtk.Box(
                        css_name='sw_message_box',
                        orientation=Gtk.Orientation.VERTICAL,
                        spacing=8,
                        margin_top=8,
                        margin_bottom=8,
                        margin_start=8,
                        margin_end=8,
        )
        dialog = Gtk.Window(
                        css_name='sw_window',
                        application=self.app,
                        titlebar=header,
                        title=f'{program_name} {self.message_type}',
                        child=box_content,
                        default_height=120,
                        default_width=540,
        )
        dialog.remove_css_class('background')
        dialog.add_css_class('sw_background')
        box_content.append(title_label)
        box_content.append(label)
        header.pack_end(btn_yes)
        header.pack_start(btn_no)
        btn_yes.connect('clicked', self.cb_btn, dialog)
        btn_yes.grab_focus()
        btn_no.connect('clicked', self.cb_btn_cancel)

        ctrl_key = Gtk.EventControllerKey()
        ctrl_key.connect('key_pressed', self.key_pressed)
        dialog.add_controller(ctrl_key)
        dialog.set_default_size(540, 120)
        dialog.set_size_request(540, 120)
        dialog.set_resizable(False)
        dialog.present()

    def key_pressed(self, _, keyval, keycode, state):
        if keyval == Gdk.KEY_Escape:
            print(keycode, state)
            return self.cb_btn_cancel(None)

    def text_editor(self):
        """Building the text editor view."""

        if Path(str(self.file)).is_file():
            title = str(Path(str(self.file)).stem)
            text = Path(str(self.file)).read_text(encoding='utf-8')
        else:
            title = str(self.file)
            text = str(self.file)

        header = Gtk.HeaderBar(
                            css_name='sw_header_top',
                            show_title_buttons=False
        )
        dialog = Gtk.Window(
                        css_name='sw_window',
                        application=self.app,
                        titlebar=header,
                        title=title,
        )
        dialog.remove_css_class('background')
        dialog.add_css_class('sw_background')
        dialog.set_default_size(1280, 720)

        btn_save = Gtk.Button(
                        css_name='sw_button_accept',
                        label=msg.msg_dict['save'],
                        valign=Gtk.Align.CENTER,
        )
        btn_save.set_size_request(120, 16)

        btn_cancel = Gtk.Button(
                        css_name='sw_button_cancel',
                        label=msg.msg_dict['cancel'],
                        valign=Gtk.Align.CENTER,
        )
        btn_cancel.set_size_request(120, 16)

        textview = Gtk.TextView(
                        css_name='sw_textview',
                        vexpand=True,
                        hexpand=True,
                        wrap_mode=Gtk.WrapMode.WORD,
                        left_margin=16,
        )
        textview.remove_css_class('view')
        textview.add_css_class('text')
        buffer = Gtk.TextBuffer()
        textview.set_buffer(buffer)
        buffer.set_text(text)

        scrolled = Gtk.ScrolledWindow(
                                    css_name='sw_scrolledwindow',
                                    propagate_natural_height=True,
                                    propagate_natural_width=True,
        )
        btn_save.connect('clicked', self.cb_btn_save, dialog, buffer)
        btn_cancel.connect('clicked', self.cb_btn_cancel)
        header.pack_end(btn_save)
        header.pack_start(btn_cancel)
        scrolled.set_child(textview)
        dialog.set_child(scrolled)
        dialog.present()

    def file_selector(self, window=None, data=None, *args, **kwargs):
        """Calling the file selection dialog window."""

        if window is None:
            window = Gtk.Window(application=self, css_name='sw_window')

        dialog = SwDialogDirectory(
                    path=self.file, title=self.title, mime_types=self.mime_types,
                    *args, **kwargs
        )
        if data:
            dialog.select_folder(
                        parent=window,
                        cancellable=Gio.Cancellable(),
                        callback=self.cb_select_folder,
                        user_data=data,
            )

        elif Path(str(self.file)).is_file():
            dialog.open(
                        parent=window,
                        cancellable=Gio.Cancellable(),
                        callback=self.cb_select_file,
                        user_data=data,
            )
        elif Path(str(self.file)).is_dir():
            dialog.select_folder(
                        parent=window,
                        cancellable=Gio.Cancellable(),
                        callback=self.cb_select_folder,
                        user_data=data,
            )

    def cb_select_file(self, dialog, res, data):
        """Callback from the folder selection dialog."""

        try:
            result = dialog.open_finish(res)
        except GLib.GError:
            _path = '1'
        else:
            _path = result.get_path()
            if data:
                try:
                    Path(_path).write_text(data, encoding='utf-8')
                except (OSError, IOError) as e:
                    print(e)

        self.quit()
        print(_path)
        return _path

    def cb_select_folder(self, dialog, res, data):
        """Callback from the folder selection dialog."""

        try:
            result = dialog.select_folder_finish(res)
        except GLib.GError:
            _path = '1'
        else:
            _path = result.get_path()
            if data:
                name = time.strftime('%Y%M%d%S')
                try:
                    Path(f'{_path}').joinpath(f'{name}.txt').write_text(data, encoding='utf-8')
                except (OSError, IOError) as e:
                    print(e)

        if not _path:
            _path = '1'

        self.quit()
        print(_path)
        return _path

    def cb_btn(self, _, dialog):
        """Callback from the accept button."""

        dialog.close()
        self.quit()
        p = '0'
        print(p)
        #return p

    def cb_btn_save(self, _, dialog, buffer):
        """Callback from the save button."""

        startiter, enditer = buffer.get_bounds()
        buffer_text = buffer.get_text(startiter, enditer, False)

        if Path(str(self.file)).is_file():
            Path(str(self.file)).write_text(buffer_text, encoding='utf-8')
            self.quit()
        else:
            self.file_selector(window=dialog, data=buffer_text)

        p = '0'
        print(p)
        return p

    def cb_btn_cancel(self, _):
        """Callback from the cancel button."""

        self.quit()
        p = '1'
        print(p)
        return p


class SwDialogDirectory(Gtk.FileDialog):
    """___file chooser dialog window___"""
    def __init__(self, path=None, title=None, mime_types=None, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.path = path
        self.title = title
        self.mime_types = mime_types
        self.mime_list = [
            'inode/directory',
            'inode/symlink',
            'application/x-ms-dos-executable',
            'application/x-ms-shortcut',
            'application/x-bat',
            'application/x-msi',
            'application/x-msdownload',
            'application/vnd.microsoft.portable-executable'
            'application/x-wine-extension-msp',
            'application/x-msdos-program',
            'application/x-executable',
            'application/x-pie-executable',
            'application/x-shellscript',
            'application/vnd.appimage'
            'application/x-desktop',
            'application/x-zerosize'
            'text/plain',
            'text/x-python',
            'text/x-python3',
            'text/x-script.python',
            'text/x-shellscript',
            'text/win-bat',
            'text/x-ms-regedit',
            'text/x-log',
        ]
        self.dialog_directory()

    def dialog_directory(self):
        """___dialog window for choose directory___"""

        if self.path is None:
            self.path = f'{Path.home()}'

        if self.title is None:
            self.title = 'Files'

        if self.mime_types is None:
            self.mime_types = self.mime_list

        file = Gio.File.new_for_commandline_arg(self.path)

        if Path(self.path).is_file():
            self.set_initial_file(file)

        elif Path(self.path).is_dir():
            self.set_initial_folder(file)

        file_filter = Gtk.FileFilter()
        file_filter.set_name('files')

        for mime_type in self.mime_types:
            file_filter.add_mime_type(mime_type)

        self.set_accept_label('_OK')
        self.set_default_filter(file_filter)
        self.set_modal(True)
        self.set_title(self.title)

        return self


class SwDownloadBar(Gtk.Application):
    """___Custom application window with progress bar___"""

    def __init__(self, _url, _filename):
        super().__init__(
                        #application_id='ru.project.Crier',
                        flags=Gio.ApplicationFlags.DEFAULT_FLAGS,
        )
        GLib.set_prgname(program_name)
        self.percent = 0
        self.exit = None
        self.url = _url
        self.totalsize = None

        try:
            with urlopen(_url) as u:
                self.totalsize = u.length
        except (URLError, HTTPError) as e:
            print(e)

        self.filename = _filename
        self.program_name = 'StartWine'
        self.window = None
        self.progressbar = None
        GLib.timeout_add(1000, self.update)

    def do_activate(self):
        """___activate application___"""

        self.window = Gtk.Window(
                            css_name='sw_window',
                            application=self,
                            default_height=120,
                            default_width=640,
                            resizable=False,
        )
        self.window.remove_css_class('background')
        self.window.add_css_class('sw_background')
        self.window.set_title(f'{self.program_name}')
        header = Gtk.HeaderBar(
                            css_name='sw_header_top',
                            show_title_buttons=False,
        )
        self.progressbar = SwProgressBar(
                                        css_name='sw_progressbar',
                                        hexpand=True,
                                        vexpand=True,
                                        margin_bottom=32,
                                        css_provider=gtk_css_provider,
        )
        self.progressbar.set_show_text(True)
        self.progressbar.set_size_request(420, 24)
        label = Gtk.Label(css_name='sw_label')
        name = str(list(self.filename.replace('/','\n').split())[-1])
        label.set_label(name)
        grid = Gtk.Grid(css_name='sw_message_box')
        grid.set_margin_start(32)
        grid.set_margin_end(32)
        grid.set_margin_bottom(8)
        grid.set_margin_top(8)
        grid.set_row_spacing(16)
        grid.attach(label, 0, 0, 1, 1)
        grid.attach(self.progressbar, 0, 1, 1, 1)
        self.window.set_titlebar(header)
        self.window.set_child(grid)
        self.add_window(self.window)
        self.window.grab_focus()
        self.window.present()

    def update(self):
        """___update self progress bar___"""

        if self.totalsize is None:
            print('Impossible to determine total size. URL not found...')
            if self.window:
                self.window.close()

            self.exit = self.quit()
            exit(1)

        if Path(self.filename).exists():
            current = os.stat(self.filename).st_size
            self.percent = current / self.totalsize

            if self.exit is None:
                if self.progressbar:
                    self.progressbar.set_fraction(self.percent)

            if self.percent >= 1:
                print('Download_completed_successfully.')
                if self.window:
                    self.window.close()

                self.exit = self.quit()

        return True


class SwExtractBar(Gtk.Application):
    """___Custom application window with progress bar___"""

    def __init__(self, _filename, _path):
        super().__init__(
                        #application_id='ru.project.Crier',
                        flags=Gio.ApplicationFlags.DEFAULT_FLAGS,
        )
        GLib.set_prgname(program_name)
        self.exit = None
        self.filename = _filename
        self.path = _path
        self.program_name = 'StartWine'
        self.window = None
        self.header = None
        self.progressbar = None
        self.label = None
        self.name = None
        self.grid = None
        GLib.timeout_add(100, self.update)

    def do_activate(self):
        """___activate application___"""

        self.window = Gtk.Window(
                                css_name='sw_window',
                                application=self,
                                default_height=120,
                                default_width=540,
                                resizable=False,
        )
        self.window.remove_css_class('background')
        self.window.add_css_class('sw_background')
        self.window.set_title(f'{self.program_name}')
        self.header = Gtk.HeaderBar(
                                    css_name='sw_header_top',
                                    show_title_buttons=False,
        )
        self.progressbar = SwProgressBar(
                                        css_name='sw_progressbar',
                                        hexpand=True,
                                        vexpand=True,
                                        margin_bottom=32,
                                        css_provider=gtk_css_provider,
        )
        self.progressbar.set_show_text(True)
        self.progressbar.set_text(Path(self.filename).name)
        self.label = Gtk.Label(css_name='sw_label')
        self.name = str('Extraction...')
        self.label.set_label(self.name)
        self.grid = Gtk.Grid(css_name='sw_message_box')
        self.grid.set_margin_start(32)
        self.grid.set_margin_end(32)
        self.grid.set_margin_bottom(8)
        self.grid.set_margin_top(8)
        self.grid.set_row_spacing(8)
        self.grid.attach(self.label, 0, 0, 1, 1)
        self.grid.attach(self.progressbar, 0, 1, 1, 1)
        self.window.set_titlebar(self.header)
        self.window.set_child(self.grid)
        self.add_window(self.window)
        self.window.grab_focus()
        self.window.present()

    def update(self):
        """___update self progress bar___"""

        if self.exit is not None:
            if self.window:
                self.window.close()
            self.quit()
            return False

        if self.progressbar:
            self.progressbar.pulse()

        return True

    def extract_tar(self, _filename, _path):
        """___extract tar archive___"""

        if Path(_filename).exists() and Path(_path).exists() and Path(_path).is_dir():
            try:
                taro = tarfile.open(_filename)
            except (IOError, OSError, PermissionError) as e:
                print(f'{tc.RED}Extraction error: {e}{tc.END}')
                self.exit = 1
                exit(1)
            else:
                for member_info in taro.getmembers():
                    taro.extract(member_info, path=_path)
                    print('Extracting: ' + member_info.name)
                taro.close()
                print('Extraction_completed_successfully.')
                self.exit = 0
        else:
            print(_path)
            print(f'{tc.RED}Extraction error: target is not a directory or not exists...{tc.END}')
            self.exit = 1
            exit(1)

    def extract_zip(self, _filename, _path):
        """___extract zip archive___"""

        if Path(_filename).exists() and Path(_path).exists() and Path(_path).is_dir():
            try:
                zipo = zipfile.ZipFile(_filename)
            except (IOError, OSError, PermissionError) as e:
                print(f'{tc.RED}Extraction error: {e}{tc.END}')
                self.exit = 1
                exit(1)
            else:
                for member_info in zipo.namelist():
                    zipo.extract(member_info, path=_path)
                    print('Extracting: ' + member_info)
                zipo.close()
                print('Extraction_completed_successfully.')
                self.exit = 0
        else:
            print(f'{tc.RED}Extraction error: target is not a directory or not exists...{tc.END}')
            self.exit = 1
            exit(1)


class SwHudSize:
    """Get font size for mangohud config."""
    def __init__(self):
        self.hud_size = 14
        self.init_hud_size()

    def init_hud_size(self):
        """Get font size for mangohud config."""

        height = 720
        mh_ratio = 55
        mh_font_ratio = os.getenv('MANGOHUD_FONT_SIZE_RATION')

        if mh_font_ratio:
            mh_ratio = int(mh_font_ratio)

        try:
            display = Gdk.Display().get_default()
        except (Exception,):
            pass
        else:
            monitors = display.get_monitors()
            if monitors:
                height = min(m.get_geometry().height for m in monitors)

        self.hud_size = int(height / mh_ratio)

    def print_hud_size(self):
        print(self.hud_size)

    def get_hud_size(self) -> int:
        return self.hud_size


def read_json_data(data):
    """___return dictionary from json file___"""
    r_data = {}
    try:
        with open(data, mode='r', encoding='utf-8') as f:
            json_data = json.load(f)
            r_data = json_data
            f.close()
    except (OSError, IOError, json.JSONDecodeError) as e:
        print(f'{tc.RED}Read json error: {e}{tc.END}')

    return r_data


def get_app_list():
    """___get shortcut app list from json data___"""
    if sw_exe_data_json.exists():
        data = read_json_data(sw_exe_data_json)
        for _, app_data in data.items():
            app_id = app_data.get('id')
            title = app_data.get('name')
            path = app_data.get('path')
            if path and path != "None":
                print(f'{tc.YELLOW2}{app_id} {tc.GREEN}{title} {tc.BLUE}{path}{tc.END}')
            else:
                print(f'{tc.YELLOW2}{app_id} {tc.GREEN}{title}{tc.END}')
    else:
        print(f'{tc.YELLOW2}To get the app list you need install it.{tc.END}')


def get_steam_list():
    """___get installed steam app list from json data___"""
    get_steam_content()
    if sw_steam_db.exists():
        data = read_json_data(sw_steam_db)
        for app_id, app_data in data.items():
            title = app_data.get('name')
            print(f'{tc.YELLOW2}{app_id} {tc.GREEN}{title}{tc.END}')
    else:
        print(f'{tc.RED}Error: Failed to get steam app list!{tc.END}')


def get_gog_list():
    """___get gog games library list from json data___"""
    if sw_gog_db.exists():
        data = read_json_data(sw_gog_db)
        _gog_exe_data = read_json_data(sw_gog_exe_data_json)
        for app_id, app_data in data.items():
            title = app_data.get('title')
            path = _gog_exe_data.get(app_id, {}).get('path')
            if path:
                print(f'{tc.YELLOW2}{app_id} {tc.GREEN}{title} {tc.BLUE}{path}{tc.END}')
            else:
                print(f'{tc.YELLOW2}{app_id} {tc.GREEN}{title}{tc.END}')
    else:
        print(f'{tc.YELLOW2}To get the app list you need to log in{tc.END}')


def get_epic_list():
    """___get epic games library list from json data___"""
    if sw_epic_items.exists():
        data = read_json_data(sw_epic_items)
        _epic_exe_data = read_json_data(sw_epic_exe_data_json)
        for app_id, app_data in data.items():
            title = app_data.get('title')
            path = _epic_exe_data.get(app_id, {}).get('path')
            if path:
                print(f'{tc.YELLOW2}{app_id} {tc.GREEN}{title} {tc.BLUE}{path}{tc.END}')
            else:
                print(f'{tc.YELLOW2}{app_id} {tc.GREEN}{title}{tc.END}')
    else:
        print(f'{tc.YELLOW2}To get the app list you need to log in{tc.END}')


def on_helper():
    """___Commandline help info___"""

    print('''
    ----------------------------------------------------------------------------
    StartWine Crier:
    It is a set of tools with dialog boxes, progress bars and others.

    ----------------------------------------------------------------------------
    Usage: [crier] [option] [optional arguments]

    ----------------------------------------------------------------------------
    Options:
    -h or '--help'                             Show help and exit
    -i     'text message'                      Info dialog window
    -e     'text message'                      Error dialog window
    -w     'text message'                      Warning dialog window
    -q     'text message' 'button1 'button2'   Question dialog window
    -f     'path'                              File chooser dialog window
    -d     'url' 'output_file'                 Download progress bar window
    --edit 'text or path to text file'         Show text or open file in text editor
    --tar  'input_file, output_file'           Tar archive extraction progress bar
    --zip  'input_file, output_file'           Zip archive extraction progress bar
    --hud                                      Print MangoHud font size
    --app-list                                 Get application list
    --steam-list                               Get installed Steam app list
    --gog-list                                 Get GOG Games library list
    --epic-list                                Get Epic Games library list
''')


if __name__ == '__main__':

    if len(argv) > 1:

        if len(argv) == 2:
            if str(argv[1]) == str('-h') or str(argv[1]) == str('--help'):
                on_helper()
            elif str(argv[1]) == str('--hud'):
                import os
                SwHudSize()
            elif str(argv[1]) == str('--app-list'):
                get_app_list()
            elif str(argv[1]) == str('--steam-list'):
                get_steam_list()
            elif str(argv[1]) == str('--gog-list'):
                get_gog_list()
            elif str(argv[1]) == str('--epic-list'):
                get_epic_list()
            else:
                on_helper()

        elif len(argv) == 3:

            if argv[1] == '-i' or argv[1] == '--info':
                app = SwCrier(text_message=[argv[2]], message_type='INFO')
                try:
                    app.run()
                except KeyboardInterrupt:
                    app.quit()

            elif argv[1] == '-e' or argv[1] == '--error':
                app = SwCrier(text_message=[argv[2]], message_type='ERROR')
                try:
                    app.run()
                except KeyboardInterrupt:
                    app.quit()

            elif argv[1] == '-w' or argv[1] == '--warning':
                app = SwCrier(text_message=[argv[2]], message_type='WARNING')
                try:
                    app.run()
                except KeyboardInterrupt:
                    app.quit()

            elif argv[1] == '-q' or argv[1] == '--question':
                app = SwCrier(
                    text_message=[argv[2]], message_type='QUESTION', response=None)
                try:
                    app.run()
                except KeyboardInterrupt:
                    app.quit()

            elif argv[1] == '--edit':
                app = SwCrier(file=argv[2], message_type='TEXT')
                try:
                    app.run()
                except KeyboardInterrupt:
                    app.quit()

            elif argv[1] == '-f' or argv[1] == '--file':
                app = SwCrier(file=argv[2], message_type='FILE')
                try:
                    app.run()
                except KeyboardInterrupt:
                    app.quit()

            elif str(argv[1]) == str('-p') or argv[1] == '--path':
                app = SwPathManager(argv[2])
                try:
                    app.run()
                except KeyboardInterrupt:
                    app.quit()
            else:
                on_helper()

        elif len(argv) == 4:

            if str(argv[1]) == str('-d') or str(argv[1]) == str('--download'):
                import os
                import multiprocessing as mp
                from threading import Thread
                from sw_pacurl import download

                url = str(argv[2])
                filename = str(argv[3])
                process = mp.Process(target=download, args=(url, filename))
                process.start()

                app = SwDownloadBar(url, filename)
                try:
                    app.run()
                except KeyboardInterrupt:
                    app.quit()

            elif str(argv[1]) == str('--tar'):
                import tarfile
                from threading import Thread

                filename = str(argv[2])
                path = str(argv[3])

                app = SwExtractBar(filename, path)
                Thread(target=app.extract_tar, args=[filename, path]).start()
                try:
                    app.run()
                except KeyboardInterrupt:
                    app.quit()

            elif str(argv[1]) == str('--zip'):
                import zipfile
                from threading import Thread

                filename = str(argv[2])
                path = str(argv[3])

                app = SwExtractBar(filename, path)
                Thread(target=app.extract_zip, args=[filename, path]).start()
                try:
                    app.run()
                except KeyboardInterrupt:
                    app.quit()
            else:
                on_helper()

        elif len(argv) == 5:

            if str(argv[1]) == str('-q') or str(argv[1]) == str('--question'):
                response = [argv[3], argv[4]]
                app = SwCrier(
                    text_message=[argv[2]], message_type='QUESTION', response=response)
                try:
                    app.run()
                except KeyboardInterrupt:
                    app.quit()
            else:
                on_helper()
        else:
            on_helper()
    else:
        on_helper()
