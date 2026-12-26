# Alvo SSH vulnerável por design: contas locais com palavras-passe fracas.
# Só para o laboratório. Nunca expor este contentor fora da máquina.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server rsyslog fail2ban iptables \
 && rm -rf /var/lib/apt/lists/*

# sshd: diretório de execução e chaves do servidor
RUN mkdir -p /run/sshd && ssh-keygen -A

# rsyslog dentro de um contentor: sem registo do kernel e sem mudança de utilizador
RUN sed -i '/imklog/s/^/#/' /etc/rsyslog.conf \
 && sed -i '/^\$PrivDrop/d' /etc/rsyslog.conf

# Contas de teste. Só a carla tem uma palavra-passe comum (Mudar123).
RUN for u in ana bruno carla diogo; do useradd -m -s /bin/bash "$u"; done \
 && echo 'ana:Xk9#tQ2!vLp7wE' | chpasswd \
 && echo 'bruno:Rr4@Wm8zN1qT6y' | chpasswd \
 && echo 'carla:Mudar123' | chpasswd \
 && echo 'diogo:Hp6Ys3Jd0wK2!m' | chpasswd

COPY lab.conf /etc/ssh/sshd_config.d/lab.conf
# A configuração Debian/Ubuntu do fail2ban usa o systemd, que não existe no contentor
RUN rm -f /etc/fail2ban/jail.d/defaults-debian.conf
COPY jail.local /etc/fail2ban/jail.local
COPY entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh /etc/fail2ban/jail.local /etc/ssh/sshd_config.d/lab.conf \
 && chmod +x /entrypoint.sh

EXPOSE 22
CMD ["/entrypoint.sh"]
