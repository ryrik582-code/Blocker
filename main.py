import sys
import threading
import tkinter as tk
from tkinter import messagebox
from datetime import datetime, time
import time as time_lib
import socket
import os
import winreg  # Для работы с реестром

# Проверка pydivert
try:
    import pydivert
except ImportError:
    import ctypes

    ctypes.windll.user32.MessageBoxW(0, "Нужен модуль pydivert!\npip install pydivert", "Ошибка", 0x10)
    sys.exit()

import pystray
from PIL import Image, ImageDraw

# --- ГЛОБАЛЬНЫЕ НАСТРОЙКИ ---
state = {
    "running": True,
    "protection_on": False,  # Этот флаг будем сохранять в файл, чтобы помнить состояние после ребута!
    "active_now": False,
    "start_time": time(9, 0),
    "end_time": time(18, 0),
    "whitelist_domains": ["python.org", "google.com", "yandex.ru"],
    "whitelist_ips": set(),
    "status_text": "ЗАГРУЗКА..."
}

# Файл для хранения настроек (чтобы после перезагрузки помнить время и ВКЛ/ВЫКЛ)
CONFIG_FILE = "blocker_config.txt"


# --- СОХРАНЕНИЕ НАСТРОЕК ---
def load_config():
    """Загружает настройки из файла при старте"""
    if not os.path.exists(CONFIG_FILE): return
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()
            # Формат: ON/OFF | 09:00 | 18:00 | site1,site2
            state["protection_on"] = (lines[0].strip() == "ON")
            t1 = lines[1].strip().split(":")
            state["start_time"] = time(int(t1[0]), int(t1[1]))
            t2 = lines[2].strip().split(":")
            state["end_time"] = time(int(t2[0]), int(t2[1]))
            sites = lines[3].strip()
            if sites:
                state["whitelist_domains"] = sites.split(",")
    except:
        pass


def save_config():
    """Сохраняет настройки в файл"""
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        f.write("ON\n" if state["protection_on"] else "OFF\n")
        f.write(state["start_time"].strftime("%H:%M") + "\n")
        f.write(state["end_time"].strftime("%H:%M") + "\n")
        f.write(",".join(state["whitelist_domains"]))


# --- ЯДРО (PyDivert) ---
def resolve_whitelist():
    ips = set()
    ips.add("127.0.0.1");
    ips.add("8.8.8.8");
    ips.add("8.8.4.4");
    ips.add("1.1.1.1")
    for domain in state["whitelist_domains"]:
        domain = domain.strip()
        if not domain: continue
        targets = [domain]
        if domain.startswith("www."):
            targets.append(domain[4:])
        else:
            targets.append(f"www.{domain}")
        for d in targets:
            try:
                data = socket.getaddrinfo(d, None, family=socket.AF_INET)
                for item in data: ips.add(item[4][0])
            except:
                pass
    state["whitelist_ips"] = ips


def packet_filter_loop():
    filter_str = "outbound and (tcp.DstPort == 80 or tcp.DstPort == 443 or udp.DstPort == 443)"
    try:
        with pydivert.WinDivert(filter_str) as w:
            for packet in w:
                if not state["running"]: break
                if not should_filter_now():
                    w.send(packet)
                    continue
                if packet.dst_addr in state["whitelist_ips"]:
                    w.send(packet)
                else:
                    pass
    except Exception:
        pass


def should_filter_now():
    if not state["protection_on"]:
        state["active_now"] = False
        state["status_text"] = "ЗАЩИТА ОТКЛЮЧЕНА"
        return False

    now = datetime.now().time()
    start = state["start_time"]
    end = state["end_time"]

    is_time = False
    if start < end:
        is_time = start <= now < end
    else:
        is_time = now >= start or now < end

    state["active_now"] = is_time
    if is_time:
        state["status_text"] = f"БЛОКИРОВКА АКТИВНА ({now.strftime('%H:%M')})"
        return True
    else:
        state["status_text"] = f"ВНЕ РАСПИСАНИЯ ({now.strftime('%H:%M')})"
        return False


# --- GUI ---
class App:
    def __init__(self, root):
        self.root = root
        self.root.title("Strict Blocker Final")
        self.root.geometry("420x620")
        self.root.protocol("WM_DELETE_WINDOW", self.hide_window)

        # Индикатор
        self.lbl_status = tk.Label(root, text="...", bg="black", fg="lime", font=("Consolas", 10), pady=5)
        self.lbl_status.pack(fill="x")

        # Кнопка
        self.btn = tk.Button(root, text="ВКЛЮЧИТЬ РЕЖИМ", bg="#e1e1e1", height=2, command=self.toggle)
        self.btn.pack(fill="x", padx=10, pady=10)

        # Автозагрузка (Чекбокс)
        self.var_autostart = tk.BooleanVar()
        self.cb_autostart = tk.Checkbutton(root, text="Запускать вместе с Windows", variable=self.var_autostart,
                                           command=self.toggle_autostart)
        self.cb_autostart.pack(pady=5)
        self.check_registry()  # Проверяем, стоит ли галочка в реестре

        # Блок времени
        self.frame_time = tk.LabelFrame(root, text="Интервал (ЧЧ:ММ)", padx=10, pady=5)
        self.frame_time.pack(fill="x", padx=10)

        self.e_start = tk.Entry(self.frame_time, width=6, font=("Arial", 11), justify="center")
        self.e_start.insert(0, state["start_time"].strftime("%H:%M"))
        self.e_start.pack(side="left", padx=5)

        tk.Label(self.frame_time, text=" — ").pack(side="left")

        self.e_end = tk.Entry(self.frame_time, width=6, font=("Arial", 11), justify="center")
        self.e_end.insert(0, state["end_time"].strftime("%H:%M"))
        self.e_end.pack(side="left", padx=5)

        self.btn_time = tk.Button(self.frame_time, text="Применить", command=self.apply_time)
        self.btn_time.pack(side="right", padx=5)

        # Список
        tk.Label(root, text="Разрешенные сайты:").pack(pady=(10, 0))
        self.txt = tk.Text(root, height=10)
        self.txt.insert("1.0", "\n".join(state["whitelist_domains"]))
        self.txt.pack(padx=10, fill="both", expand=True)

        self.btn_list = tk.Button(root, text="Обновить список", command=self.save_list_gui)
        self.btn_list.pack(pady=10)

        resolve_whitelist()
        self.init_tray()
        self.filter_thread = threading.Thread(target=packet_filter_loop, daemon=True)
        self.filter_thread.start()
        self.update_ui_loop()

        # Если при запуске мы поняли, что режим был ВКЛ - сразу блокируем интерфейс
        if state["protection_on"]:
            self.lock_interface(True)
            # Если программа запустилась сама (при старте винды) - сразу сворачиваем в трей
            # Простой способ проверить - если аргументов запуска нет или спец флаг
            # Но проще просто не показывать окно сразу, если режим активен
            if state["active_now"]:
                self.root.withdraw()

                # --- РАБОТА С РЕЕСТРОМ (AUTORUN) ---

    def check_registry(self):
        """Проверяет, есть ли программа в автозагрузке"""
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0,
                                 winreg.KEY_READ)
            winreg.QueryValueEx(key, "StrictBlocker")
            key.Close()
            self.var_autostart.set(True)
        except WindowsError:
            self.var_autostart.set(False)

    def toggle_autostart(self):
        """Добавляет или удаляет программу из автозагрузки"""
        exe_path = sys.executable  # Путь к python.exe или к вашему .exe файлу
        # Если запуск через python скрипт - нужно немного иначе, но для скомпилированного .exe это сработает идеально

        # Если мы запускаем .py, то sys.executable указывает на python.exe. Нам нужен аргумент скрипта.
        if not getattr(sys, 'frozen', False):
            # Мы в режиме скрипта (.py)
            # Лучше компилируйте в EXE перед использованием этой функции!
            # Но для теста попробуем прописать: python.exe "путь\к\script.py"
            cmd = f'"{sys.executable}" "{os.path.abspath(__file__)}"'
        else:
            # Мы в режиме EXE
            cmd = f'"{sys.executable}"'

        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0,
                             winreg.KEY_SET_VALUE)

        if self.var_autostart.get():
            winreg.SetValueEx(key, "StrictBlocker", 0, winreg.REG_SZ, cmd)
            messagebox.showinfo("Автозагрузка", "Программа добавлена в автозапуск!")
        else:
            try:
                winreg.DeleteValue(key, "StrictBlocker")
                messagebox.showinfo("Автозагрузка", "Программа убрана из автозапуска.")
            except:
                pass
        key.Close()

    def toggle(self):
        if state["protection_on"] and state["active_now"]:
            messagebox.showwarning("Строгий режим", "Нельзя отключить блокировку!")
            return
        state["protection_on"] = not state["protection_on"]
        save_config()  # Сохраняем состояние
        self.lock_interface(state["protection_on"])

    def lock_interface(self, lock):
        s = "disabled" if lock else "normal"
        self.e_start.config(state=s)
        self.e_end.config(state=s)
        self.btn_time.config(state=s)
        self.txt.config(state=s)
        self.btn_list.config(state=s)

    def apply_time(self):
        try:
            s_str = self.e_start.get().strip()
            e_str = self.e_end.get().strip()
            s_time = datetime.strptime(s_str, "%H:%M").time()
            e_time = datetime.strptime(e_str, "%H:%M").time()
            state["start_time"] = s_time
            state["end_time"] = e_time
            save_config()  # Сохраняем время
            messagebox.showinfo("Успех", "Время обновлено и сохранено.")
        except ValueError:
            messagebox.showerror("Ошибка", "Формат ЧЧ:ММ")

    def save_list_gui(self):
        text = self.txt.get("1.0", "end")
        import re
        doms = re.split(r'[,\s\n]+', text)
        state["whitelist_domains"] = [x.strip() for x in doms if x.strip()]
        resolve_whitelist()
        save_config()  # Сохраняем список
        messagebox.showinfo("OK", "Список IP обновлен и сохранен.")

    def update_ui_loop(self):
        self.lbl_status.config(text=state["status_text"])
        if state["active_now"]:
            self.lbl_status.config(bg="red", fg="white")
            self.btn.config(text="БЛОКИРОВКА НЕОТКЛЮЧАЕМА", state="disabled", bg="#ffaaaa")
            if self.e_start['state'] == 'normal': self.lock_interface(True)
        elif state["protection_on"]:
            self.lbl_status.config(bg="yellow", fg="black")
            self.btn.config(text="РЕЖИМ ОЖИДАНИЯ (ОТКЛЮЧИТЬ)", state="normal", bg="#ffffcc")
            if self.e_start['state'] == 'normal': self.lock_interface(True)
        else:
            self.lbl_status.config(bg="green", fg="white")
            self.btn.config(text="ВКЛЮЧИТЬ РЕЖИМ", state="normal", bg="#e1e1e1")
            if self.e_start['state'] == 'disabled': self.lock_interface(False)
        self.root.after(1000, self.update_ui_loop)

    # --- TRAY ---
    def init_tray(self):
        img = Image.new('RGB', (64, 64), color='red')
        menu = (pystray.MenuItem('Открыть', self.show_window), pystray.MenuItem('Выход', self.quit_app))
        self.tray = pystray.Icon("StrictPro", img, "Strict Pro", menu)

    def hide_window(self):
        self.root.withdraw()
        threading.Thread(target=self.tray.run, daemon=True).start()

    def show_window(self, icon, item):
        self.tray.stop()
        self.root.after(0, self.root.deiconify)

    def quit_app(self, icon, item):
        if state["active_now"]:
            self.tray.stop()
            self.root.after(0, lambda: [self.root.deiconify(), messagebox.showerror("Строгий режим", "Нельзя выйти!")])
            return
        self.tray.stop()
        state["running"] = False
        self.root.destroy()
        sys.exit()


if __name__ == "__main__":
    # Сначала пробуем загрузить конфиг
    load_config()

    import ctypes

    if not ctypes.windll.shell32.IsUserAnAdmin():
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, " ".join(sys.argv), None, 1)
        sys.exit()
    root = tk.Tk()
    app = App(root)
    root.mainloop()
