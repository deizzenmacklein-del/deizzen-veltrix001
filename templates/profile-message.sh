# Installed as /etc/profile.d/90-veltrix-message.sh
if [ -n "$PS1" ] && [ -r "/etc/deizzen-veltrix/banner.txt" ]; then
    sed "s/{user}/${USER}/g" /etc/deizzen-veltrix/banner.txt
    echo "  Account : ${USER}"
    echo "  Server  : $(hostname)"
    echo "  Date    : $(date '+%Y-%m-%d %H:%M')"
fi
