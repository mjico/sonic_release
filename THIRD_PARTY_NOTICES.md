# 第三方许可说明

本仓库的 [GPL-3.0-only](LICENSE) 仅适用于工作台原创内容。上游源码、运行时软件包、内核和镜像未随本仓库分发。以下项目由用户安装或由脚本按需获取，保留各自的版权和许可证。

- [libteam](https://github.com/jpirko/libteam/blob/36282dd3d685402fa179e2da4bef7d0c46ee3f9f/COPYING)：LGPL 2.1，具体版本范围以各文件声明为准。容器版另用 Debian 源码包和 SONiC 补丁。
- [SWSS](https://github.com/sonic-net/sonic-swss)、[SAI Redis](https://github.com/sonic-net/sonic-sairedis)、[SWSS Common](https://github.com/sonic-net/sonic-swss-common)、[SAI](https://github.com/opencomputeproject/SAI)：以所获取版本的许可证和文件头为准。
- [SONiC Buildimage](https://github.com/sonic-net/sonic-buildimage) 包含不同来源的组件、补丁及构建规则。VS 镜像各包的授权独立于本工作台。
- 其他外部依赖包括 [WSL2 Linux Kernel](https://github.com/microsoft/WSL2-Linux-Kernel)、Linux、iproute2、iputils、FRRouting、tcpdump、lldpd、Docker 和发行版工具。

如另行分发生成的内核、修改后的程序或容器镜像，请核对实际版本的许可证，保留版权与修改声明，并按相应条款提供许可证文本和对应源码。
