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

import itertools

import gi
gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gtk, Gdk, GLib, Pango, Gsk, Graphene

class SwProgressBar(Gtk.Widget):
    """___custom progress bar widget with some effects___"""
    def __init__(
                self,
                color='#aaaaaa',
                background_color='#000000',
                shadow_color='#2080ff',
                border_color='#2080ff',
                progress_foreground='#ff8020',
                progress_background='#2080ff',
                width=240,
                height=24,
                font_family='Sans',
                font_size=12,
                border=0,
                corner=32,
                text=None,
                show_text=False,
                fraction=None,
                pulse_step=250,
                style='circle',
                css_provider=None,
                orientation='horizontal',
                *args, **kwargs):
        super().__init__(
            *args, **kwargs,
            width_request=240, height_request=24)

        self.snapshot = None
        self.width = width
        self.height = height
        self.font_family = font_family
        self.font_size = font_size
        self.border = border
        self.corner = corner
        self.blur = 0.0

        self.ch = 0
        self.path_list = []
        self.rect_list = []

        self.counter = None
        self.tick = None
        self.max_count = 0
        self.text = text
        self.show_text = show_text
        self.fraction = fraction
        self.pulse_step = pulse_step
        self.timeout = None

        self.direct = list(range(10, 255))
        self.reverse = list(range(10, 255))
        self.reverse.reverse()
        self.iter_color = itertools.cycle(self.direct + self.reverse)
        self.orientation = orientation
        self.style = style
        self.css_provider = css_provider
        self.style_list = ['circle', 'rectangle', 'dash']

        self.fg = Gdk.RGBA()
        self.bg = Gdk.RGBA()
        self.sd = Gdk.RGBA()
        self.bd = Gdk.RGBA()
        self.p_fg = Gdk.RGBA()
        self.p_bg = Gdk.RGBA()

        self.color = color
        self.background_color = background_color
        self.shadow_color = shadow_color
        self.border_color = border_color
        self.progress_foreground = progress_foreground
        self.progress_background = progress_background

        self.fg.parse(color)
        self.bg.parse(background_color)
        self.sd.parse(shadow_color)
        self.bd.parse(border_color)
        self.p_fg.parse(progress_foreground)
        self.p_bg.parse(progress_background)

        self.set_size_request(self.width, self.height)

        if self.css_provider is not None:
            self.set_define_colors()

    def get_define_colors(self):
        """Get current define colors from css provider"""

        define_colors = {}
        if self.css_provider:
            css_list = self.css_provider.to_string().splitlines()
            for x in css_list:
                if '@define-color sw_' in x:
                    if len([x.split(' ')[2].strip(';')]) > 0:
                        define_colors[x.split(' ')[1]] = [x.split(' ')[2].strip(';')][0]

        return define_colors

    def set_define_colors(self):
        """Set define color for custom widget from css theme."""

        dcolors = self.get_define_colors()

        if len(dcolors) != 0:
            self.set_foreground(dcolors['sw_invert_bg_color'])
            self.set_background(dcolors['sw_bg_color'])
            self.set_progress_color(
                                    dcolors['sw_invert_progress_color'],
                                    dcolors['sw_accent_fg_color'],
            )
            self.set_border_color(dcolors['sw_accent_fg_color'])
            self.set_shadow_color(dcolors['sw_accent_bg_color'])

    def check_tick_callback(self):
        """Check tick callback added or not."""

        if self.tick is not None:
            self.remove_tick_callback(self.tick)

        if self.counter is not None or self.fraction is not None:
            self.tick = self.add_tick_callback(self._tick_callback)

    def do_snapshot(self, snapshot):
        """Do snapshot of widget"""

        self.snapshot = snapshot
        self._bar(snapshot)

    def _text_layout(self, _):
        """Create Pango layout context"""

        font = Pango.FontDescription.new()
        font.set_family(self.font_family)
        font.set_size(self.font_size * Pango.SCALE)
        context = self.get_pango_context()
        layout = Pango.Layout(context)
        layout.set_font_description(font)
        metrics = context.get_metrics(font, context.get_language())
        self.ch = metrics.get_height() / 1000

        return layout, metrics

    def _set_pango_layout(self, snapshot, layout, metrics, x, _):
        """Set Pango layout"""

        point = Graphene.Point()
        chr_w = metrics.get_approximate_char_width() / 1000
        dgt_w = metrics.get_approximate_digit_width() / 1000

        if self.text is not None:
            len_dgt = len([e for e in self.text if e.isdigit()])
            len_chr = len([e for e in self.text if e.isalpha()])
            len_spc = len([e for e in self.text if e.isspace()])
            len_text = (len_chr * chr_w) + (len_dgt * dgt_w) + (len_spc * chr_w * 2)
            point.x = (x / 2) - (len_text / 2)
            point.y = 0
            layout.set_text(self.text)
            snapshot.save()
            snapshot.translate(point)
            snapshot.append_layout(layout, self.fg)
            snapshot.restore()

        elif self.fraction is not None:
            text = f'{round(self.fraction * 100, 1)} %'
            len_dgt = len([e for e in text if e.isdigit()])
            len_chr = len([e for e in text if e.isalpha()])
            point.x = x/2 - (len_chr * chr_w + len_dgt * dgt_w) / 2
            point.y = 0
            layout.set_text(text)
            snapshot.save()
            snapshot.translate(point)
            snapshot.append_layout(layout, self.fg)
            snapshot.restore()

    def _set_shadow(self, snapshot, x, y):
        """Shadow and border layouts"""

        rectt = Graphene.Rect().init(0, self.ch, x, y)
        rrect = Gsk.RoundedRect()
        rrect.init_from_rect(rectt, self.corner)
        snapshot.append_outset_shadow(
                            rrect, self.sd, 0, 0, 1.0 + self.border, self.blur
        )
        builder = Gsk.PathBuilder.new()
        builder.add_rounded_rect(rrect)
        builder_path = builder.to_path()
        snapshot.append_fill(builder_path, Gsk.FillRule.WINDING, self.bg)

        snapshot.append_border(
                        rrect,
                        [self.border, self.border, self.border, self.border],
                        [self.bd, self.bd, self.bd, self.bd]
        )

    def _bar(self, snapshot):
        """Do snapshot of progressbar widget"""

        x = self.width
        y = self.height
        mc = self.max_count + 2
        self.ch = 0
        self.path_list = []
        self.rect_list = []

        if self.get_show_text():
            layout, metrics = self._text_layout(snapshot)
            self._set_shadow(snapshot, x, y)
            self._set_pango_layout(snapshot, layout, metrics, x, y)
        else:
            self._set_shadow(snapshot, x, y)

        builder = Gsk.PathBuilder.new()
        for i in range(0, self.max_count):
            _rect = Graphene.Rect()
            _point = Graphene.Point()
            _round = Gsk.RoundedRect()

            if self.style == 'circle':

                if self.orientation == 'horizontal':
                    _point.init(i * x/mc + 3*x/(2*mc), y/2 + self.ch)
                    builder.add_circle(_point, (y/(2*mc) + x/(2*mc))/4)

                elif self.orientation == 'vertical':
                    _point.init(x/2, y - 3*y/(2*mc) + self.ch - (i * y/mc))
                    builder.add_circle(_point, (y/(2*mc) + x/(2*mc))/4)

            elif self.style == 'rectangle':

                if self.orientation == 'horizontal':
                    _rect.init(
                        i * x/mc + 5*x/(4*mc), self.ch + y/3, x/(2*mc), y/3
                    )
                elif self.orientation == 'vertical':
                    _rect.init(
                        x/3, y*(5*mc - 9)/(5*mc) + self.ch - (i * y/mc), x/3, y/(2*mc)
                    )
                _round.init_from_rect(_rect, self.corner)
                builder.add_rounded_rect(_round)

            elif self.style == 'dash':

                if self.orientation == 'horizontal':
                    _rect.init(
                        i * x/mc + 5*x/(4*mc), self.ch + 47*y/96, x/(2*mc), y/48
                    )
                elif self.orientation == 'vertical':
                    _rect.init(
                        x/2 - x/48, y*(5*mc - 9)/(5*mc) + self.ch - (i * y/mc), x/24, y/48
                    )
                _round.init_from_rect(_rect, self.corner)
                builder.add_rounded_rect(_round)

            builder_path = builder.to_path()
            snapshot.append_fill(builder_path, Gsk.FillRule.WINDING, self.p_bg)
            self.path_list.append(builder_path)

        if self.counter is not None:
            count = self.counter
            for i in range(0, count):
                if self.snapshot:
                    self.snapshot.append_fill(
                        self.path_list[i], Gsk.FillRule.WINDING, self.p_fg)

        if self.fraction is not None:
            count = round(int(self.fraction * self.max_count))
            for i in range(0, count):
                if self.snapshot:
                    self.snapshot.append_fill(
                        self.path_list[i], Gsk.FillRule.WINDING, self.p_fg)

    def do_size_allocate(self, width, height, _):
        """..."""

        self.width = width
        self.height = height

        if self.orientation == 'horizontal':

            if width < 160:
                self.width = 160

            if height < 16:
                self.height = 16

            self.max_count = int(self.width / 20) - 2

        if self.orientation == 'vertical':

            if width < 16:
                self.width = 16

            if height < 160:
                self.height = 160

            self.max_count = int(self.height / 20) - 2

    def set_fraction(self, fraction: int):
        """..."""
        self.check_tick_callback()
        self.fraction = fraction
        self.queue_draw()

    def get_fraction(self):
        """..."""
        return self.fraction

    def set_text(self, text: str):
        """..."""
        self.text = text

    def get_text(self):
        """..."""
        return self.text

    def set_show_text(self, show: bool):
        """..."""
        self.show_text = show

    def get_show_text(self):
        """..."""
        return self.show_text

    def set_pulse_step(self, step: int):
        """..."""
        self.pulse_step = step

    def get_pulse_step(self):
        """..."""
        return self.pulse_step

    def set_font_size(self, size: int):
        """..."""
        self.font_size = size

    def get_font_size(self):
        """..."""
        return self.font_size

    def set_foreground(self, color: str):
        """..."""
        self.color = color
        self.fg.parse(color)

    def get_foreground(self):
        """..."""
        return self.fg.to_string()

    def set_background(self, background_color: str):
        """..."""
        self.background_color = background_color
        self.bg.parse(background_color)

    def get_background(self):
        """..."""
        return self.bg.to_string()

    def set_shadow_color(self, shadow_color: str):
        """..."""
        self.shadow_color = shadow_color
        self.sd.parse(shadow_color)

    def get_shadow_color(self):
        """..."""
        return self.sd.to_string()

    def set_border_color(self, border_color: str):
        """..."""
        self.border_color = border_color
        self.bd.parse(border_color)

    def get_border_color(self):
        """..."""
        return self.bd.to_string()

    def set_progress_color(self, color: str, background_color: str):
        """..."""
        self.progress_foreground = color
        self.progress_background = background_color
        self.p_fg.parse(color)
        self.p_bg.parse(background_color)

    def get_progress_color(self):
        """..."""
        return self.p_fg.to_string(), self.p_bg.to_string()

    def set_size(self, width: int, height: int):
        """..."""
        self.width = width
        self.height = height
        self.set_size_request(self.width, self.height)

    def get_size(self):
        """..."""
        return [self.get_width(), self.get_height()]

    def set_border(self, width: int):
        """..."""
        self.border = width

    def get_border(self):
        """..."""
        return self.border

    def set_corner(self, corner: int):
        """..."""
        self.corner = corner

    def get_corner(self):
        """..."""
        return self.corner

    def set_style(self, style: str):
        """..."""
        if style not in self.style_list:
            print(f'Value error: The style must be one of {self.style_list}')
        else:
            self.style = style

    def get_style(self):
        """..."""
        return self.style

    def set_orientation(self, orientation: str):
        """..."""
        if orientation in ['horizontal', 'vertical']:
            self.orientation = orientation
        else:
            print('Value error: The orientation must be horizontal or vertical')

    def pulse(self):
        """..."""
        self.check_tick_callback()
        return self._update()

    def stop(self):
        """..."""
        GLib.Source.remove(self.timeout)
        self.counter = None
        self.queue_draw()

    def _update(self):
        """..."""
        self.fraction = 0.0
        if self.counter is None:
            self.counter = 0

        self.counter += 1
        if self.counter == self.max_count + 1:
            self.counter = 0

        self.queue_draw()
        return True

    def _tick_callback(self, widget, frame_clock):
        """..."""
        _ = widget, frame_clock
        next_color = next(self.iter_color)
        self.blur = float(next_color / 5)
        self.queue_draw()
        return True

