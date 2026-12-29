#!/bin/bash

set -e
set -x

ENV_FILE=/tmp/env.sh

. ${ENV_FILE}

# setup MODULE_SRC_DIR env var
cwd=`pwd`
if [ -z "${MODULE_SRC_DIR}" ]; then
    if [ -e "$cwd/src/ssh2-module.cpp" ]; then
        MODULE_SRC_DIR=$cwd
    else
        MODULE_SRC_DIR=$WORKDIR/module-ssh2
    fi
fi
echo "export MODULE_SRC_DIR=${MODULE_SRC_DIR}" >> ${ENV_FILE}

echo "export QORE_UID=1000" >> ${ENV_FILE}
echo "export QORE_GID=1000" >> ${ENV_FILE}

. ${ENV_FILE}

export MAKE_JOBS=4

# build module and install
echo && echo "-- building module --"
mkdir -p ${MODULE_SRC_DIR}/build
cd ${MODULE_SRC_DIR}/build
cmake .. -DCMAKE_BUILD_TYPE=debug -DCMAKE_INSTALL_PREFIX=${INSTALL_PREFIX}
make -j${MAKE_JOBS}
make install

# Verify that each module owns exactly its current provider presentation catalog contribution.
${MODULE_SRC_DIR}/test/docker_test/check-i18n.sh

# add Qore user and group
if ! grep -q "^qore:x:${QORE_GID}" /etc/group; then
    addgroup -g ${QORE_GID} qore
fi
if ! grep -q "^qore:x:${QORE_UID}" /etc/passwd; then
    adduser -u ${QORE_UID} -D -G qore -h /home/qore -s /bin/bash qore
fi

# generate SSH keys
gosu qore:qore ssh-keygen -q -f /home/qore/.ssh/id_rsa -N ""
gosu qore:qore cp /home/qore/.ssh/id_rsa.pub /home/qore/.ssh/authorized_keys
chmod 600 /home/qore/.ssh/authorized_keys

# turn on sshd debugging output
#echo LogLevel DEBUG3 >> /etc/ssh/sshd_config

# own everything by the qore user
chown -R qore:qore ${MODULE_SRC_DIR} /home/qore

passwd -u qore

# the tests refuse host keys, and so close connections before authentication, on purpose; OpenSSH 9.8 and later
# then refuse further connections from the test client for a while (PerSourcePenalties "noauth"), so the client
# address is exempted where the server has the setting
if /usr/sbin/sshd -T -h /home/qore/.ssh/id_rsa 2>/dev/null | grep -qi '^persourcepenalties '; then
    echo "PerSourcePenaltyExemptList 127.0.0.1/32,::1/128" >> /etc/ssh/sshd_config
fi

# run SSH server
mkdir -p /var/run/sshd
/usr/sbin/sshd -h /home/qore/.ssh/id_rsa # -E /var/log/sshd

# run the tests
export QORE_MODULE_DIR=${MODULE_SRC_DIR}/qlib:${MODULE_SRC_DIR}/build:${QORE_MODULE_DIR}
cd ${MODULE_SRC_DIR}
# the tests must load the modules that this job built, not the copies that the image already has
${MODULE_SRC_DIR}/test/docker_test/check-loaded-modules.sh ${MODULE_SRC_DIR}/build gosu qore:qore

for test in test/*.qtest; do
    gosu qore:qore qore $test -vv
done

# the exchange suites start an SSH server of their own as the test user
gosu qore:qore python3 test/atomic-exchange/run.py --build build

# ... and they still do once the tests have run
${MODULE_SRC_DIR}/test/docker_test/check-loaded-modules.sh ${MODULE_SRC_DIR}/build gosu qore:qore
