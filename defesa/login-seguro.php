<?php
// Correção proposta para o formulário vulnerável dos cenários 1 a 3.
// Exemplo didático, não aplicado à DVWA: bloqueio temporário da conta, atraso
// progressivo, mensagem genérica e consultas preparadas. Validado no laboratório
// com scripts/validacao/mitigacao-login.sh (ver PASSOS-VALIDACAO.md).
//
// Tabelas esperadas:
//   users(user VARCHAR PRIMARY KEY, password_hash VARCHAR)
//   login_falhas(user VARCHAR PRIMARY KEY, failed_login INT, last_failed DATETIME)
// O contador fica numa tabela própria, indexada pelo nome submetido, para que uma
// conta inexistente tenha o mesmo tratamento (atraso e bloqueio) que uma conta real.
//
// Revisão 1.1 (análise do código da versão 1.0):
//  - a versão 1.0 respondia sem atraso a contas inexistentes, o que revelava pelo tempo
//    de resposta quais as contas que existem; agora o tratamento é igual;
//  - a leitura e o incremento do contador eram separados, e pedidos em paralelo (o Hydra
//    usa várias linhas de execução) podiam ultrapassar MAX_FALHAS; agora a linha é
//    bloqueada (SELECT ... FOR UPDATE) até ao incremento;
//  - o fim do bloqueio era calculado comparando NOW() do MySQL com time() do PHP, que
//    podem estar em fusos horários diferentes; agora é calculado só no MySQL;
//  - o atraso é aplicado depois de libertar a transação, para não manter a linha bloqueada.
//
// Revisão 1.2 (teste T7 de scripts/validacao/mitigacao-login.sh, 27/12/2026): com oito pedidos
// em paralelo, seis terminaram com erro 500 (MySQL 1213, deadlock). O INSERT IGNORE dentro da
// transação deixava um bloqueio partilhado na linha, e o SELECT ... FOR UPDATE de cada pedido
// esperava pelos dos outros. Agora a linha é criada antes da transação (confirmada de imediato),
// a transação só pede o bloqueio exclusivo, e um deadlock ou tempo de espera esgotado é repetido
// até 3 vezes. Se mesmo assim falhar, a exceção chega à página: nenhuma palavra-passe foi testada.

const MAX_FALHAS   = 5;     // falhas permitidas antes do bloqueio
const BLOQUEIO_MIN = 15;    // minutos de bloqueio após MAX_FALHAS
const ATRASO_MAX   = 8;     // segundos
const REPETICOES   = 3;     // tentativas em caso de deadlock (1213) ou espera esgotada (1205)

function autenticar(PDO $db, string $user, string $pass): bool {
    for ($n = 1; ; $n++) {
        try {
            // Fora da transação: cria a linha do contador se ainda não existir.
            $db->prepare('INSERT INTO login_falhas (user, failed_login) VALUES (?, 0)
                          ON DUPLICATE KEY UPDATE user = user')->execute([$user]);
            return autenticar_transacao($db, $user, $pass);
        } catch (PDOException $e) {
            if ($db->inTransaction()) {
                $db->rollBack();
            }
            $codigo = isset($e->errorInfo[1]) ? (int)$e->errorInfo[1] : 0;
            if (!in_array($codigo, [1213, 1205], true) || $n >= REPETICOES) {
                throw $e;
            }
            usleep(50000 * $n);    // 50 ms, 100 ms
        }
    }
}

function autenticar_transacao(PDO $db, string $user, string $pass): bool {
    $db->beginTransaction();
    $st = $db->prepare('SELECT f.failed_login,
                               TIMESTAMPDIFF(SECOND, f.last_failed, NOW()) AS seg_desde_falha,
                               u.password_hash
                        FROM login_falhas f LEFT JOIN users u ON u.user = f.user
                        WHERE f.user = ? FOR UPDATE');
    $st->execute([$user]);
    $row = $st->fetch(PDO::FETCH_ASSOC);
    $falhas = (int)$row['failed_login'];

    // Conta bloqueada: recusa sem verificar a palavra-passe.
    // Depois do bloqueio, o contador não volta a zero: cada nova falha bloqueia outra vez,
    // pelo que um atacante passa a ter uma tentativa por período de bloqueio.
    if ($falhas >= MAX_FALHAS && $row['seg_desde_falha'] !== null
        && (int)$row['seg_desde_falha'] < BLOQUEIO_MIN * 60) {
        $db->commit();
        return false;
    }

    // Conta inexistente: calcula um hash com o mesmo custo, para gastar o mesmo tempo.
    if ($row['password_hash'] !== null) {
        $ok = password_verify($pass, $row['password_hash']);
    } else {
        password_hash($pass, PASSWORD_DEFAULT);
        $ok = false;
    }
    if ($ok) {
        $db->prepare('UPDATE login_falhas SET failed_login = 0 WHERE user = ?')->execute([$user]);
        $db->commit();
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);   // nova sessão após login
        }
        return true;
    }
    // Falha: incrementa o contador e atrasa a resposta (1 s, 2 s, 4 s, 8 s, 8 s, ...).
    $db->prepare('UPDATE login_falhas SET failed_login = failed_login + 1, last_failed = NOW() WHERE user = ?')
       ->execute([$user]);
    $db->commit();
    sleep(min(ATRASO_MAX, 2 ** $falhas));
    return false;
}

// Na página: a mesma mensagem para qualquer falha, e registo para o SIEM.
// if (!autenticar($db, $_POST['username'], $_POST['password'])) {
//     error_log("login falhado user={$_POST['username']} ip={$_SERVER['REMOTE_ADDR']}");
//     echo 'Utilizador ou palavra-passe incorretos.';
// }
