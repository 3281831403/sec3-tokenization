卡号换成令牌之后，两个不同卡号被映射成同一个令牌，退款直接退到了别人账上：同一张卡号每次换出的令牌必须完全相同；不同的卡号必须换出不同的令牌；令牌本身不得能反推出卡号；令牌必须按业务域隔离，同一个卡号在支付域与营销域下换出的令牌必须不同；令牌换回卡号只能走受控接口，并且每次都要留下记录；批量令牌化时每个批次各自独立，后一批不得沿用前一批的结果。不变量有两条：令牌与输入一一对应；跨域同名输入得到不同令牌。

## 数据形状

存储是一个普通字典，mappings 把令牌映射到记录，每条记录含 value 与 domain 两个键；audit 是只增列表，记录含 token、domain 与 action 三个键，action 的取值固定为 lookup。

策略是一个普通字典，含四个键：secret 是令牌派生用的密钥；domains 是允许的业务域列表；lookup_audit 表示反查是否留审计；min_token_length 表示允许的最短令牌长度。没有密钥的批处理请求无法派生令牌。

## 返回值

derive_token 返回定长小写十六进制字符串，长度不低于 32 个字符。

store_mapping 返回一个字典，含 token、value、domain 与 created 四个键。完全相同的三元组重复写入时 created 为假，且不重复落库。

token_batch 的入参把批次名映射到该批次的原值列表，返回的每个批次只包含本批次的原值与令牌，另有 duplicates 表示本批次内重复出现的原值，issues 表示策略问题，ok 表示该批次是否既无策略问题也无重复值。

## 异常

令牌已被占用且指向别的原值或别的域时，store_mapping 抛出 TokenCollisionError，原有映射保持不变。

令牌在别的域下被反查时，detokenize 抛出 DomainMismatchError；未知令牌抛出 KeyError；策略不可用时 detokenize 抛出 ValueError。

validate_policy 返回按字母升序排列的问题代码，取值只可能是 no-domain-binding、no-lookup-audit、short-token 三者之一或其中若干的组合，空列表表示策略可用。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 数据保护与脱敏 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |