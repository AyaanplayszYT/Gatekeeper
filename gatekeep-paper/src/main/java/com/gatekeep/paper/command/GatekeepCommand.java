package com.gatekeep.paper.command;

import com.gatekeep.core.model.WhitelistEntry;
import com.mojang.brigadier.Command;
import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import io.papermc.paper.command.brigadier.CommandSourceStack;
import io.papermc.paper.command.brigadier.Commands;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;

/**
 * Paper Brigadier command tree delegating execution to {@link GatekeepCommandHandler}.
 */
public final class GatekeepCommand {

    private final GatekeepCommandHandler handler;

    public GatekeepCommand(GatekeepCommandHandler handler) {
        this.handler = handler;
    }

    public LiteralArgumentBuilder<CommandSourceStack> buildCommand() {
        return Commands.literal("gatekeep")
                .requires(src -> GatekeepCommandHandler.hasAnyPermission(src.getSender()))
                .executes(ctx -> {
                    handler.sendHelp(ctx.getSource().getSender());
                    return Command.SINGLE_SUCCESS;
                })
                .then(Commands.literal("help").executes(ctx -> {
                    handler.sendHelp(ctx.getSource().getSender());
                    return Command.SINGLE_SUCCESS;
                }))
                .then(Commands.literal("info")
                        .requires(src -> src.getSender().hasPermission("gatekeep.command.info"))
                        .executes(ctx -> {
                            handler.executeInfo(ctx.getSource().getSender());
                            return Command.SINGLE_SUCCESS;
                        }))
                .then(Commands.literal("stats")
                        .requires(src -> src.getSender().hasPermission("gatekeep.command.stats"))
                        .executes(ctx -> {
                            handler.executeStats(ctx.getSource().getSender());
                            return Command.SINGLE_SUCCESS;
                        }))
                .then(Commands.literal("reload")
                        .requires(src -> src.getSender().hasPermission("gatekeep.command.reload"))
                        .executes(ctx -> {
                            handler.executeReload(ctx.getSource().getSender());
                            return Command.SINGLE_SUCCESS;
                        }))
                .then(Commands.literal("check")
                        .requires(src -> src.getSender().hasPermission("gatekeep.command.check"))
                        .then(Commands.argument("target", StringArgumentType.word())
                                .suggests((ctx, builder) -> {
                                    for (Player p : Bukkit.getOnlinePlayers()) {
                                        builder.suggest(p.getName());
                                    }
                                    return builder.buildFuture();
                                })
                                .executes(ctx -> {
                                    handler.executeCheck(ctx.getSource().getSender(),
                                            StringArgumentType.getString(ctx, "target"));
                                    return Command.SINGLE_SUCCESS;
                                })))
                .then(Commands.literal("whitelist")
                        .requires(src -> src.getSender().hasPermission("gatekeep.command.whitelist"))
                        .executes(ctx -> {
                            handler.executeWhitelistList(ctx.getSource().getSender());
                            return Command.SINGLE_SUCCESS;
                        })
                        .then(Commands.argument("target", StringArgumentType.word())
                                .suggests((ctx, builder) -> {
                                    for (Player p : Bukkit.getOnlinePlayers()) {
                                        builder.suggest(p.getName());
                                    }
                                    return builder.buildFuture();
                                })
                                .executes(ctx -> {
                                    handler.executeWhitelistAdd(ctx.getSource().getSender(),
                                            StringArgumentType.getString(ctx, "target"),
                                            "Added by command");
                                    return Command.SINGLE_SUCCESS;
                                })
                                .then(Commands.argument("reason", StringArgumentType.greedyString())
                                        .executes(ctx -> {
                                            handler.executeWhitelistAdd(ctx.getSource().getSender(),
                                                    StringArgumentType.getString(ctx, "target"),
                                                    StringArgumentType.getString(ctx, "reason"));
                                            return Command.SINGLE_SUCCESS;
                                        }))))
                .then(Commands.literal("unwhitelist")
                        .requires(src -> src.getSender().hasPermission("gatekeep.command.whitelist"))
                        .then(Commands.argument("target", StringArgumentType.word())
                                .suggests((ctx, builder) -> {
                                    for (WhitelistEntry e : handler.persistentWhitelistEntries()) {
                                        builder.suggest(e.value());
                                    }
                                    return builder.buildFuture();
                                })
                                .executes(ctx -> {
                                    handler.executeWhitelistRemove(ctx.getSource().getSender(),
                                            StringArgumentType.getString(ctx, "target"));
                                    return Command.SINGLE_SUCCESS;
                                })));
    }
}
