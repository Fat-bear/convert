#!/usr/bin/env python3
"""TCP端口转发工具

用于将本地监听端口的流量转发到另一个目标主机/端口，适合配合 cpolar 等隧道服务使用。
特别适合配合 MDUT-Extend、exe/jar 漏洞利用工具使用，将 cpolar 本地映射端口转发到实际服务端口。
"""

import argparse
import asyncio
import logging
import signal
import sys
from typing import Tuple


def parse_address(value: str) -> Tuple[str, int]:
    if ":" not in value:
        raise argparse.ArgumentTypeError("地址格式必须为 host:port，例如 127.0.0.1:5400")
    host, port_str = value.rsplit(":", 1)
    try:
        port = int(port_str)
    except ValueError:
        raise argparse.ArgumentTypeError("端口必须是整数")
    if not (0 < port < 65536):
        raise argparse.ArgumentTypeError("端口必须在 1-65535 之间")
    return host, port


async def forward_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while not reader.at_eof():
            data = await reader.read(4096)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except asyncio.CancelledError:
        pass
    except Exception as exc:
        logging.debug("转发异常: %s", exc)
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def handle_connection(client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter, target_host: str, target_port: int) -> None:
    peer = client_writer.get_extra_info("peername")
    local = client_writer.get_extra_info("sockname")
    logging.info("接收连接：%s -> %s", peer, local)
    try:
        target_reader, target_writer = await asyncio.open_connection(target_host, target_port)
    except Exception as exc:
        logging.error("无法连接目标 %s:%s: %s", target_host, target_port, exc)
        client_writer.close()
        await client_writer.wait_closed()
        return

    task1 = asyncio.create_task(forward_stream(client_reader, target_writer))
    task2 = asyncio.create_task(forward_stream(target_reader, client_writer))

    done, pending = await asyncio.wait([task1, task2], return_when=asyncio.FIRST_COMPLETED)
    for task in pending:
        task.cancel()
    client_writer.close()
    target_writer.close()
    await asyncio.gather(client_writer.wait_closed(), target_writer.wait_closed(), return_exceptions=True)
    logging.info("连接已关闭：%s", peer)


async def start_server(listen_host: str, listen_port: int, target_host: str, target_port: int) -> None:
    server = await asyncio.start_server(
        lambda r, w: handle_connection(r, w, target_host, target_port),
        listen_host,
        listen_port,
    )

    addrs = ", ".join(str(sock.getsockname()) for sock in server.sockets or [])
    logging.info("端口转发已启动：%s -> %s:%s", addrs, target_host, target_port)
    async with server:
        await server.serve_forever()


def setup_logging(debug: bool) -> None:
    level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="TCP 端口转发工具，适用于 cpolar、ngrok 等隧道配合使用。"
    )
    parser.add_argument(
        "--listen",
        type=parse_address,
        required=True,
        help="本地监听地址，格式 host:port，例如 127.0.0.1:21000",
    )
    parser.add_argument(
        "--target",
        type=parse_address,
        required=True,
        help="目标地址，格式 host:port，例如 127.0.0.1:5400",
    )
    parser.add_argument(
        "--cpolar",
        type=parse_address,
        help="可选：cpolar 公网地址和端口，格式 host:port，例如 31.tcp.cpolar.top:10222",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="启用调试日志，显示更多运行细节",
    )
    return parser


def main() -> int:
    parser = create_parser()
    args = parser.parse_args()
    setup_logging(args.debug)

    listen_host, listen_port = args.listen
    target_host, target_port = args.target

    if args.cpolar is not None:
        cpolar_host, cpolar_port = args.cpolar
        logging.info(
            "cpolar 映射：%s:%s -> 本地监听 %s:%s",
            cpolar_host,
            cpolar_port,
            listen_host,
            listen_port,
        )
        print(
            f"MDUT 填写回连地址: IP={cpolar_host} 端口={cpolar_port}"
        )

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    for signame in ("SIGINT", "SIGTERM"):
        try:
            loop.add_signal_handler(getattr(signal, signame), loop.stop)
        except NotImplementedError:
            pass

    try:
        loop.run_until_complete(start_server(listen_host, listen_port, target_host, target_port))
    except KeyboardInterrupt:
        logging.info("用户已中断，退出程序")
    except Exception as exc:
        logging.error("运行失败：%s", exc)
        return 1
    finally:
        loop.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
